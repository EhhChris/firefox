/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

// DenBrowser per-request attestation header injector — v3 protocol
// (ML-KEM-1024 key encapsulation, HKDF-SHA-384, AES-256-GCM).
//
// Adds attestation headers to outbound HTTPS requests and, on Windows,
// attaches the workstation certificate selected from the Windows certificate
// store:
//
//   X-DenBrowser-Ts:    current Unix timestamp (seconds, decimal string).
//   X-DenBrowser-Nonce: base64( 16 random bytes ), fresh per request.
//   X-DenBrowser-Token: base64( kem_ct(1568) || IV(12) || AES-256-GCM-ct ).
//   X-DenBrowser-Machine-Cert: base64( machine certificate DER ).
//
// The ciphertext decrypts to a canonical plaintext that binds the request
// to its method, host, path, and body hash:
//
//   "denbrowser-attest:v3\n<nonce_b64>\n<ts>\n<host>\n<method>\n<path>\n<sha384_hex>"
//
// kem_ct is an ML-KEM-1024 (FIPS 203) ciphertext.  The AES-256 key comes from its
// shared secret through HKDF-SHA-384.  The proxy accepts no older format.
//
// Replaying the captured (Ts, Nonce, Token) triple in a different request
// now fails because:
//   - The proxy rejects any nonce it has already seen (replay cache).
//   - The plaintext binds the request semantics, so a captured token is only
//     valid for the exact (method, host, path, body) it was issued for.
//
// A deployment may front several partner applications, each behind its own
// attestation proxy with its own keypair.  The proxy table below maps the
// domains a partner's proxy serves to that proxy's public key, and a request
// is attested with the key of the entry claiming its host.  A host claimed by
// no entry is sent out untouched.
//
// The proxy private keys never appear in this file or the browser binary;
// only the proxies' public keys are embedded.

#include "DenBrowserAttest.h"

#include "cert.h"
#include "certt.h"
#include "keyhi.h"
#include "kyber.h"
#include "mozilla/Base64.h"
#include "mozilla/Logging.h"
#include "mozilla/StaticMutex.h"
#include "mozilla/UniquePtr.h"
#include "nsComponentManagerUtils.h"
#include "nsHttp.h"
#include "nsHttpRequestHead.h"
#include "nsICloneableInputStream.h"
#include "nsICryptoHash.h"
#include "nsIInputStream.h"
#include "nsIURI.h"
#include "nsStreamUtils.h"
#include "nsString.h"
#include "nsTArray.h"
#include "pk11pub.h"
#include "prtime.h"
#include "ScopedNSSTypes.h"
#include "secasn1.h"
#include "secitem.h"

#include <algorithm>
#include <cstdint>
#ifdef XP_WIN
#  include <windows.h>
#  include <wincrypt.h>
#endif

#include <cstring>
#include <iterator>  // std::size
#include <utility>

namespace denbrowser {

using mozilla::UniqueCERTSubjectPublicKeyInfo;
using mozilla::UniquePK11SlotInfo;
using mozilla::UniquePK11SymKey;
using mozilla::UniqueSECItem;
using mozilla::UniqueSECKEYPublicKey;

static mozilla::LazyLogModule sLog("DenBrowserAttest");

// ── Proxy table ───────────────────────────────────────────────────────────────
//
// One entry per attestation proxy.  A deployment fronting several partner
// applications runs one proxy per partner, each with its own keypair, so the
// browser has to pick the right key for the host it is about to talk to
// rather than assuming a single global proxy.
//
// Each entry pairs the domains a proxy serves with:
//   - mAttestKey — SubjectPublicKeyInfo DER of that proxy's ML-KEM-1024
//     attestation public key.  Its private half stays on the proxy and never
//     belongs in this file.  A valid ML-KEM-1024 SPKI blob is 1590 bytes,
//     first byte 0x30 (ASN.1 SEQUENCE).
//   - mSpkiPin — sha384 of that proxy's TLS server-cert SubjectPublicKeyInfo,
//     used by patch 012's VerifyProxyPin().  Null when the deployment has not
//     pinned this proxy.
//
// The block between the DEN: PROXY_TABLE sentinels is GENERATED: build.sh
// (Step 2.5) rewrites it from the "proxies" array in config/site-config.json.
// Do not hand-edit it — edit the JSON and rebuild.  The default below is the
// unconfigured, empty table, in which every function here is a silent no-op
// and requests go out unmodified, so dev builds work before any proxy exists.
//
//   config/site-config.json:
//     "proxies": [
//       { "name":       "partner-a",
//         "domains":    ["app.partner-a.example.com"],
//         "attest_key": "partner-a-public.der",
//         "tls_cert":   "partner-a-tls.crt" }
//     ]
//
//   scripts/gen-attest-key.sh --name partner-a
//   scripts/gen-proxy-tls.sh  --name partner-a --host app.partner-a.example.com
//
// There is deliberately no catch-all/wildcard domain: a host nobody claims is
// not proxied, so attesting it would leak attestation headers to third-party
// servers that have no key to verify them.

struct DenProxyEntry {
  // Label from site-config.json, used in log messages.  A null name
  // terminates the table.
  const char* mName;
  // Hostnames this proxy fronts, null-terminated.  Matched exactly or as a
  // parent domain ("partner-a.com" also claims "app.partner-a.com").
  const char* const* mDomains;
  // Attestation public key (SPKI DER) and its length.
  const uint8_t* mAttestKey;
  uint32_t mAttestKeyLen;
  // 48-byte sha384(SPKI) TLS pin, or null when this proxy is not pinned.
  // Read only by patch 012; harmlessly unused when that patch is skipped.
  const uint8_t* mSpkiPin;
};

// clang-format off
// ── DEN: PROXY_TABLE ──
static const DenProxyEntry kDenProxies[] = {
  {nullptr, nullptr, nullptr, 0, nullptr},
};
// ── DEN END: PROXY_TABLE ──
// clang-format on

// Table slots including the terminator.  The key cache below is sized from
// this, so a generated table of any length needs no other change here.
static constexpr size_t kDenProxySlots = std::size(kDenProxies);

// ── Token key derivation parameters ───────────────────────────────────────────
// Part of the wire contract with the proxy's verifier (proxy/src/attest.rs):
// both sides must derive the same AES key from the ML-KEM shared secret, so a
// change to either value is a protocol change and needs a new version label.
//
// kKdfInfo is HKDF's "info" input (sent without its terminating NUL).  It ties
// the derived key to this protocol version and to its single use.
static constexpr char kKdfInfo[] = "denbrowser-attest:v3 aes-256-gcm key";
static constexpr int kAesKeyBytes = 32;  // AES-256

// ── Host → proxy lookup ───────────────────────────────────────────────────────

// Exact host match, or aHost is a subdomain of aPat.  Same rule the site
// filter (patch 014) applies, so one deployment's domain lists behave
// identically wherever they appear.
static bool ProxyHostMatch(const nsACString& aHost, const char* aPat) {
  if (!aPat) return false;
  size_t hostLen = aHost.Length();
  while (hostLen > 0 && aHost.CharAt(hostLen - 1) == '.') {
    --hostLen;
  }
  nsDependentCString rawPat(aPat);
  size_t patLen = rawPat.Length();
  while (patLen > 0 && rawPat.CharAt(patLen - 1) == '.') {
    --patLen;
  }
  if (hostLen == 0 || patLen == 0) return false;
  const auto host = Substring(aHost, 0, hostLen);
  const auto pat = Substring(rawPat, 0, patLen);
  if (host.Equals(pat, nsCaseInsensitiveCStringComparator)) return true;
  // Subdomain match: host must end with "." + pattern.
  if (hostLen > patLen + 1) {
    return host.CharAt(hostLen - patLen - 1) == '.' &&
           Substring(host, hostLen - patLen)
               .Equals(pat, nsCaseInsensitiveCStringComparator);
  }
  return false;
}

// Index into kDenProxies of the proxy fronting aHost, or -1 when no configured
// proxy claims it.  First match wins, so when one entry's domain is a parent of
// another's, list the more specific entry first (build.sh warns about this).
static int32_t FindProxyForHost(const nsACString& aHost) {
  for (int32_t i = 0; kDenProxies[i].mName; ++i) {
    for (const char* const* d = kDenProxies[i].mDomains; d && *d; ++d) {
      if (ProxyHostMatch(aHost, *d)) return i;
    }
  }
  return -1;
}

// ── Cached proxy public keys ──────────────────────────────────────────────────

static mozilla::StaticMutex sKeyMutex;
// Imported keys, parallel to kDenProxies.  Process-lifetime; never freed.
static SECKEYPublicKey* sProxyPubKeys[kDenProxySlots];
static bool sKeysLoaded = false;

// Import the proxies' public keys, once per process.  A bad key is skipped, so it
// affects only its own proxy.
static void EnsureProxyKeysLoadedLocked(
    const mozilla::StaticMutexAutoLock& aLock) {
  if (sKeysLoaded) return;
  sKeysLoaded = true;

  for (size_t i = 0; kDenProxies[i].mName; ++i) {
    const DenProxyEntry& entry = kDenProxies[i];

    // Valid SPKI DER starts with 0x30 (ASN.1 SEQUENCE).
    if (!entry.mAttestKey || entry.mAttestKeyLen == 0 ||
        entry.mAttestKey[0] != 0x30) {
      MOZ_LOG(sLog, mozilla::LogLevel::Error,
              ("DenBrowserAttest: proxy \"%s\" has no valid attestation key — "
               "its traffic will NOT be attested.",
               entry.mName));
      continue;
    }

    SECItem spkiItem = {siBuffer, const_cast<uint8_t*>(entry.mAttestKey),
                        entry.mAttestKeyLen};

    UniqueCERTSubjectPublicKeyInfo spki(
        SECKEY_DecodeDERSubjectPublicKeyInfo(&spkiItem));
    if (!spki) {
      MOZ_LOG(sLog, mozilla::LogLevel::Error,
              ("DenBrowserAttest: SECKEY_DecodeDERSubjectPublicKeyInfo failed "
               "for proxy \"%s\" (bad DER bytes?).",
               entry.mName));
      continue;
    }

    UniqueSECKEYPublicKey key(SECKEY_ExtractPublicKey(spki.get()));
    if (!key) {
      MOZ_LOG(sLog, mozilla::LogLevel::Error,
              ("DenBrowserAttest: SECKEY_ExtractPublicKey failed for proxy "
               "\"%s\".",
               entry.mName));
      continue;
    }

    // Skip any other kind of key.  The proxy then refuses the unattested
    // requests, which makes the mistake easy to see.
    if (key->keyType != kyberKey || key->u.kyber.params != params_ml_kem1024 ||
        key->u.kyber.publicValue.len != MLKEM1024_PUBLIC_KEY_BYTES) {
      MOZ_LOG(sLog, mozilla::LogLevel::Error,
              ("DenBrowserAttest: the attestation key of proxy \"%s\" is not "
               "an ML-KEM-1024 public key — its traffic will NOT be attested.  "
               "Regenerate it with scripts/gen-attest-key.sh and rebuild.",
               entry.mName));
      continue;
    }

    sProxyPubKeys[i] = key.release();
  }
}

// The public key of proxy aIndex, or nullptr when that entry has no usable one.
static SECKEYPublicKey* GetProxyPublicKey(int32_t aIndex) {
  if (aIndex < 0 || static_cast<size_t>(aIndex) >= kDenProxySlots) {
    return nullptr;
  }
  mozilla::StaticMutexAutoLock lock(sKeyMutex);
  EnsureProxyKeysLoadedLocked(lock);
  return sProxyPubKeys[aIndex];
}

#ifdef XP_WIN
// ---- Windows machine certificate -----------------------------------------
//
// The machine certificate is a public document. This code deliberately reads
// only its encoded DER bytes; it neither opens nor proves possession of the
// corresponding private key. The proxy combines CA verification with a
// forward-DNS check of the certificate CN against the TCP peer address.
//
// Managed stores take precedence over ordinary stores. Within the first store
// containing a usable match, the certificate expiring latest wins so normal
// auto-enrollment overlap selects the replacement certificate. The result is
// cached for the process lifetime; certificate enrollment or renewal requires
// a browser restart.

static constexpr uint32_t kMaxMachineCertDerBytes = 16 * 1024;

struct MachineCertStoreLocation {
  DWORD mFlags;
  const char* mLabel;
};

static const MachineCertStoreLocation kMachineCertStoreLocations[] = {
    {CERT_SYSTEM_STORE_LOCAL_MACHINE_GROUP_POLICY,
     "LocalMachine\\GroupPolicy\\MY"},
    {CERT_SYSTEM_STORE_CURRENT_USER_GROUP_POLICY,
     "CurrentUser\\GroupPolicy\\MY"},
    {CERT_SYSTEM_STORE_LOCAL_MACHINE, "LocalMachine\\MY"},
    {CERT_SYSTEM_STORE_CURRENT_USER, "CurrentUser\\MY"},
};

class ScopedMachineCertStore final {
 public:
  explicit ScopedMachineCertStore(HCERTSTORE aStore) : mStore(aStore) {}
  ~ScopedMachineCertStore() {
    if (mStore) {
      CertCloseStore(mStore, 0);
    }
  }

  HCERTSTORE get() const { return mStore; }

 private:
  ScopedMachineCertStore(const ScopedMachineCertStore&) = delete;
  ScopedMachineCertStore& operator=(const ScopedMachineCertStore&) = delete;
  HCERTSTORE mStore;
};

// Add one Windows spelling of the workstation name. DNS names are ASCII in
// the proxy protocol, so the A APIs avoid a lossy UTF-16 conversion while
// still covering the FQDN, unqualified DNS name, and NetBIOS name.
static void AppendComputerName(COMPUTER_NAME_FORMAT aFormat,
                               nsTArray<nsCString>& aNames) {
  DWORD length = 0;
  if (GetComputerNameExA(aFormat, nullptr, &length) ||
      GetLastError() != ERROR_MORE_DATA || length <= 1) {
    return;
  }

  AutoTArray<char, 256> buffer;
  buffer.SetLength(length);
  if (!GetComputerNameExA(aFormat, buffer.Elements(), &length) || length == 0) {
    return;
  }

  nsCString name(buffer.Elements(), length);
  for (const auto& existing : aNames) {
    if (name.Equals(existing, nsCaseInsensitiveCStringComparator)) {
      return;
    }
  }
  aNames.AppendElement(std::move(name));
}

static bool CertificateNamesComputer(PCCERT_CONTEXT aCertificate,
                                     const nsTArray<nsCString>& aNames,
                                     nsACString& aMatchedName) {
  DWORD charCount =
      CertGetNameStringA(aCertificate, CERT_NAME_ATTR_TYPE, 0,
                         const_cast<char*>(szOID_COMMON_NAME), nullptr, 0);
  if (charCount <= 1) {
    return false;
  }

  AutoTArray<char, 256> commonName;
  commonName.SetLength(charCount);
  if (CertGetNameStringA(aCertificate, CERT_NAME_ATTR_TYPE, 0,
                         const_cast<char*>(szOID_COMMON_NAME),
                         commonName.Elements(), charCount) != charCount) {
    return false;
  }

  nsDependentCString candidate(commonName.Elements(), charCount - 1);
  for (const auto& name : aNames) {
    if (candidate.Equals(name, nsCaseInsensitiveCStringComparator)) {
      aMatchedName.Assign(candidate);
      return true;
    }
  }
  return false;
}

static bool FindMachineCertificateInStore(
    const MachineCertStoreLocation& aLocation,
    const nsTArray<nsCString>& aComputerNames, nsTArray<uint8_t>& aDer,
    nsACString& aMatchedName) {
  DWORD flags = aLocation.mFlags | CERT_STORE_OPEN_EXISTING_FLAG |
                CERT_STORE_READONLY_FLAG;
  ScopedMachineCertStore store(
      CertOpenStore(CERT_STORE_PROV_SYSTEM_REGISTRY_W, 0, 0, flags, L"MY"));
  if (!store.get()) {
    MOZ_LOG(sLog, mozilla::LogLevel::Debug,
            ("DenBrowserAttest: machine certificate store %s is unavailable.",
             aLocation.mLabel));
    return false;
  }

  bool found = false;
  FILETIME bestNotAfter{};
  PCCERT_CONTEXT certificate = nullptr;
  while (
      (certificate = CertEnumCertificatesInStore(store.get(), certificate))) {
    if (!(certificate->dwCertEncodingType & X509_ASN_ENCODING) ||
        certificate->cbCertEncoded == 0 ||
        certificate->cbCertEncoded > kMaxMachineCertDerBytes ||
        CertVerifyTimeValidity(nullptr, certificate->pCertInfo) != 0) {
      continue;
    }

    nsAutoCString matchedName;
    if (!CertificateNamesComputer(certificate, aComputerNames, matchedName)) {
      continue;
    }

    if (found && CompareFileTime(&certificate->pCertInfo->NotAfter,
                                 &bestNotAfter) <= 0) {
      continue;
    }

    found = true;
    bestNotAfter = certificate->pCertInfo->NotAfter;
    aDer.Clear();
    aDer.AppendElements(certificate->pbCertEncoded, certificate->cbCertEncoded);
    aMatchedName.Assign(matchedName);
  }

  return found;
}

static mozilla::StaticMutex sMachineCertMutex;
static bool sMachineCertScanned = false;
// Process-lifetime immutable cache, guarded by sMachineCertMutex.
static nsCString* sMachineCertBase64 = nullptr;

static void EnsureMachineCertificateLoaded() {
  if (sMachineCertScanned) {
    return;
  }
  sMachineCertScanned = true;

  nsTArray<nsCString> computerNames;
  AppendComputerName(ComputerNameDnsFullyQualified, computerNames);
  AppendComputerName(ComputerNameDnsHostname, computerNames);
  AppendComputerName(ComputerNameNetBIOS, computerNames);
  if (computerNames.IsEmpty()) {
    MOZ_LOG(sLog, mozilla::LogLevel::Error,
            ("DenBrowserAttest: Windows returned no workstation hostname; "
             "the machine certificate header will be omitted."));
    return;
  }

  for (const auto& location : kMachineCertStoreLocations) {
    nsTArray<uint8_t> der;
    nsAutoCString matchedName;
    if (!FindMachineCertificateInStore(location, computerNames, der,
                                       matchedName)) {
      continue;
    }

    nsAutoCString encoded;
    nsresult rv = mozilla::Base64Encode(
        reinterpret_cast<const char*>(der.Elements()), der.Length(), encoded);
    if (NS_FAILED(rv)) {
      MOZ_LOG(sLog, mozilla::LogLevel::Error,
              ("DenBrowserAttest: failed to encode the machine certificate "
               "from %s.",
               location.mLabel));
      return;
    }

    sMachineCertBase64 = new nsCString(encoded);
    MOZ_LOG(sLog, mozilla::LogLevel::Info,
            ("DenBrowserAttest: loaded machine certificate CN=%s from %s.",
             matchedName.get(), location.mLabel));
    return;
  }

  MOZ_LOG(sLog, mozilla::LogLevel::Warning,
          ("DenBrowserAttest: no current machine certificate names this "
           "Windows workstation; X-DenBrowser-Machine-Cert will be omitted."));
}

static bool GetMachineCertificateBase64(nsACString& aCertificate) {
  mozilla::StaticMutexAutoLock lock(sMachineCertMutex);
  EnsureMachineCertificateLoaded();
  if (!sMachineCertBase64) {
    return false;
  }
  aCertificate.Assign(*sMachineCertBase64);
  return true;
}
#endif  // XP_WIN

// ── Body hashing ──────────────────────────────────────────────────────────────
// Returns lowercase hex SHA-384 of the request body.  Clones the upload stream
// so the original is left untouched and the actual upload sends the same bytes
// the proxy will hash on its side.  A null stream correctly hashes as empty;
// clone, read, or hash failures are returned to the caller rather than silently
// producing a digest for a partial body.

static nsresult HashBody(nsIInputStream* aUploadStream, uint64_t aUploadLength,
                         nsACString& aHexHash) {
  nsCOMPtr<nsICryptoHash> hasher =
      do_CreateInstance("@mozilla.org/security/hash;1");
  if (!hasher) return NS_ERROR_FAILURE;
  nsresult rv = hasher->Init(nsICryptoHash::SHA384);
  NS_ENSURE_SUCCESS(rv, rv);

  if (aUploadStream && aUploadLength > 0) {
    nsCOMPtr<nsIInputStream> clone;
    rv = NS_CloneInputStream(aUploadStream, getter_AddRefs(clone));
    NS_ENSURE_SUCCESS(rv, rv);

    char buf[4096];
    uint64_t remaining = aUploadLength;
    while (remaining > 0) {
      uint32_t toRead = static_cast<uint32_t>(
          std::min<uint64_t>(sizeof(buf), remaining));
      uint32_t read = 0;
      rv = clone->Read(buf, toRead, &read);
      NS_ENSURE_SUCCESS(rv, rv);
      if (read == 0) {
        return NS_ERROR_UNEXPECTED;
      }

      rv = hasher->Update(reinterpret_cast<uint8_t*>(buf), read);
      NS_ENSURE_SUCCESS(rv, rv);
      remaining -= read;
    }
  }

  nsAutoCString rawDigest;
  rv = hasher->Finish(false /* aASCII=false → raw bytes */, rawDigest);
  NS_ENSURE_SUCCESS(rv, rv);

  static const char kHexDigits[] = "0123456789abcdef";
  aHexHash.Truncate();
  aHexHash.SetCapacity(rawDigest.Length() * 2);
  for (uint32_t i = 0; i < rawDigest.Length(); ++i) {
    uint8_t b = static_cast<uint8_t>(rawDigest.CharAt(i));
    aHexHash.Append(kHexDigits[b >> 4]);
    aHexHash.Append(kHexDigits[b & 0xf]);
  }
  return NS_OK;
}

// ── Body binding policy ─────────────────────────────────────────────────────
// Uploads larger than this are sent "unbound" (no body hash) so the proxy can
// stream them straight through instead of buffering + hashing.  This must stay
// at or below the proxy's BOUND_BODY_MAX so a *bound* upload is never buffered
// past the proxy's cap and rejected with 413.  That cap is pingora's request
// retry-buffer limit (BODY_BUF_LIMIT, 64 KiB): the proxy verifies a bound body
// in full before contacting the upstream and then relies on that retry buffer
// to replay it, and the buffer silently truncates past its capacity.  Origin,
// replay, timestamp, and method/host/path binding still apply to unbound
// uploads; only per-body integrity is dropped for them.
static const uint64_t kMaxBoundBodyBytes = 64 * 1024;  // 64 KiB (proxy retry-buffer cap)

// Decide whether to skip the body hash (emit the "unbound" sentinel) for this
// upload.  We skip when the body is too large to hash cheaply up front, or when
// the stream cannot be cloned (we cannot hash it without consuming the bytes the
// actual upload still needs to send).
static bool ShouldSkipBodyHash(nsIInputStream* aUploadStream,
                               uint64_t aUploadLength) {
  if (!aUploadStream || aUploadLength == 0) {
    return false;  // No body: sha384("") is correct and trivial to bind.
  }

  // mReqContentLength is populated when Firefox normalizes the upload stream,
  // and describes the whole upload.  Available() only reports bytes that can
  // be read without blocking and is not a stream-length API.
  if (aUploadLength > kMaxBoundBodyBytes) {
    return true;
  }

  // Not cloneable → hashing would consume the upload bytes.  Stream unbound.
  nsCOMPtr<nsICloneableInputStream> cloneable = do_QueryInterface(aUploadStream);
  if (!cloneable || !cloneable->GetCloneable()) {
    return true;
  }
  return false;
}

// ── Public API ────────────────────────────────────────────────────────────────

nsresult AddAttestHeaders(mozilla::net::nsHttpRequestHead& aHead, nsIURI* aURI,
                          nsIInputStream* aUploadStream,
                          uint64_t aUploadLength) {
  MOZ_ASSERT(aURI);

  // Clear these first, so a page can't set them itself and a redirect can't
  // carry them to another host.
  (void)aHead.ClearHeader(
      mozilla::net::nsHttp::ResolveAtom("X-DenBrowser-Ts"_ns));
  (void)aHead.ClearHeader(
      mozilla::net::nsHttp::ResolveAtom("X-DenBrowser-Nonce"_ns));
  (void)aHead.ClearHeader(
      mozilla::net::nsHttp::ResolveAtom("X-DenBrowser-Token"_ns));
  (void)aHead.ClearHeader(
      mozilla::net::nsHttp::ResolveAtom("X-DenBrowser-Machine-Cert"_ns));

  if (!kDenProxies[0].mName) {
    static bool sWarnedUnconfigured = false;
    mozilla::StaticMutexAutoLock lock(sKeyMutex);
    if (!sWarnedUnconfigured) {
      sWarnedUnconfigured = true;
      MOZ_LOG(sLog, mozilla::LogLevel::Warning,
              ("DenBrowserAttest: no proxies configured — request attestation "
               "is DISABLED.  Add a \"proxies\" entry to "
               "config/site-config.json (see scripts/gen-attest-key.sh) and "
               "rebuild."));
    }
    return NS_OK;
  }

  // ── 1. Scheme & Host ─────────────────────────────────────────────────────
  // Only attest over HTTPS.  Over http:// anyone on the network could read the
  // token and the machine certificate.
  bool isHttps = false;
  if (NS_FAILED(aURI->SchemeIs("https", &isHttps)) || !isHttps) {
    return NS_OK;
  }
  nsAutoCString host;
  if (NS_FAILED(aURI->GetAsciiHost(host)) || host.IsEmpty()) {
    return NS_OK;
  }

  // ── 2. Proxy selection ───────────────────────────────────────────────────
  // Attest only to hosts a configured proxy fronts, with that proxy's own key.
  // Anything else is left untouched: a third-party server holds no private key
  // to verify these headers, so sending them there would only leak them.
  int32_t proxyIndex = FindProxyForHost(host);
  if (proxyIndex < 0) {
    MOZ_LOG(sLog, mozilla::LogLevel::Debug,
            ("DenBrowserAttest: no proxy configured for host=%s — sending "
             "unattested.",
             host.get()));
    return NS_OK;
  }

  // NSS starts on first use, and this may be the first use.
  if (!EnsureNSSInitializedChromeOrContent()) {
    MOZ_LOG(sLog, mozilla::LogLevel::Error,
            ("DenBrowserAttest: NSS initialization failed."));
    return NS_ERROR_FAILURE;
  }

  SECKEYPublicKey* proxyPubKey = GetProxyPublicKey(proxyIndex);
  if (!proxyPubKey) {
    return NS_OK;  // Unusable key for this proxy — already logged.
  }

  // ── 3. Timestamp ─────────────────────────────────────────────────────────
  int64_t ts = static_cast<int64_t>(PR_Now() / PR_USEC_PER_SEC);
  nsAutoCString tsStr;
  tsStr.AppendInt(ts);

  // ── 4. Method (already uppercase in nsHttpRequestHead) ───────────────────
  nsAutoCString method;
  aHead.Method(method);

  // ── 5. Path + query (strip fragment; servers never see it) ───────────────
  nsAutoCString path;
  if (NS_FAILED(aURI->GetPathQueryRef(path))) {
    return NS_ERROR_FAILURE;
  }
  int32_t fragIdx = path.FindChar('#');
  if (fragIdx >= 0) path.Truncate(fragIdx);
  if (path.IsEmpty()) path.AssignLiteral("/");

  // ── 6. Random 16-byte nonce + base64 ─────────────────────────────────────
  uint8_t nonceBytes[16];
  if (PK11_GenerateRandom(nonceBytes, sizeof(nonceBytes)) != SECSuccess) {
    MOZ_LOG(sLog, mozilla::LogLevel::Error,
            ("DenBrowserAttest: PK11_GenerateRandom (nonce) failed."));
    return NS_ERROR_FAILURE;
  }
  nsAutoCString nonceB64;
  nsresult nsrv = mozilla::Base64Encode(
      reinterpret_cast<const char*>(nonceBytes), sizeof(nonceBytes), nonceB64);
  if (NS_FAILED(nsrv)) return NS_ERROR_FAILURE;

  // ── 7. Body binding (sha384 hex, or the "unbound" sentinel) ──────────────
  nsAutoCString bodyHex;
  if (ShouldSkipBodyHash(aUploadStream, aUploadLength)) {
    // Large / unhashable upload: emit the authenticated "unbound" marker and
    // let the proxy stream the body without buffering.  (See the proxy's
    // request_body_filter and attest.rs BodyBinding::Unbound.)
    bodyHex.AssignLiteral("unbound");
  } else {
    nsresult rv = HashBody(aUploadStream, aUploadLength, bodyHex);
    NS_ENSURE_SUCCESS(rv, rv);
  }

  // ── 8. Canonical plaintext ───────────────────────────────────────────────
  nsAutoCString plaintext;
  plaintext.AppendLiteral("denbrowser-attest:v3\n");
  plaintext.Append(nonceB64);
  plaintext.Append('\n');
  plaintext.Append(tsStr);
  plaintext.Append('\n');
  plaintext.Append(host);
  plaintext.Append('\n');
  plaintext.Append(method);
  plaintext.Append('\n');
  plaintext.Append(path);
  plaintext.Append('\n');
  plaintext.Append(bodyHex);

  // ── 9. ML-KEM-1024 encapsulation against the proxy's public key ──────────
  // PK11_ImportPublicKey writes to the key it is given, so import a copy of the
  // cached one.  Destroying the copy also frees the imported object.
  UniquePK11SlotInfo slot(PK11_GetInternalSlot());
  if (!slot) {
    MOZ_LOG(sLog, mozilla::LogLevel::Error,
            ("DenBrowserAttest: PK11_GetInternalSlot failed."));
    return NS_ERROR_FAILURE;
  }

  UniqueSECKEYPublicKey kemKey(SECKEY_CopyPublicKey(proxyPubKey));
  if (!kemKey ||
      PK11_ImportPublicKey(slot.get(), kemKey.get(), PR_FALSE) ==
          CK_INVALID_HANDLE) {
    MOZ_LOG(sLog, mozilla::LogLevel::Error,
            ("DenBrowserAttest: importing the proxy's ML-KEM-1024 key failed."));
    return NS_ERROR_FAILURE;
  }

  // Marked sensitive, so the shared secret can't be read out of the NSS token.
  // HKDF uses it there.
  PK11SymKey* sharedSecretRaw = nullptr;
  SECItem* kemCtRaw = nullptr;
  SECStatus kemRv = PK11_Encapsulate(
      kemKey.get(), CKM_HKDF_DERIVE, PK11_ATTR_SESSION | PK11_ATTR_SENSITIVE,
      CKF_DERIVE, &sharedSecretRaw, &kemCtRaw);
  UniquePK11SymKey sharedSecret(sharedSecretRaw);
  UniqueSECItem kemCt(kemCtRaw);

  if (kemRv != SECSuccess || !sharedSecret || !kemCt ||
      kemCt->len != MLKEM1024_CIPHERTEXT_BYTES) {
    MOZ_LOG(sLog, mozilla::LogLevel::Error,
            ("DenBrowserAttest: ML-KEM-1024 encapsulation failed."));
    return NS_ERROR_FAILURE;
  }

  // ── 10. HKDF-SHA-384 (RFC 5869, no salt) → 256-bit AES key ───────────────
  CK_HKDF_PARAMS hkdfParams = {
      CK_TRUE,             // bExtract
      CK_TRUE,             // bExpand
      CKM_SHA384,          // prfHashMechanism
      CKF_HKDF_SALT_NULL,  // ulSaltType: no salt
      nullptr,             // pSalt
      0,                   // ulSaltLen
      CK_INVALID_HANDLE,   // hSaltKey
      reinterpret_cast<CK_BYTE_PTR>(const_cast<char*>(kKdfInfo)),
      sizeof(kKdfInfo) - 1,  // ulInfoLen, without the terminating NUL
  };
  SECItem hkdfParamItem = {siBuffer, reinterpret_cast<uint8_t*>(&hkdfParams),
                           sizeof(hkdfParams)};

  UniquePK11SymKey aesKey(PK11_Derive(sharedSecret.get(), CKM_HKDF_DERIVE,
                                      &hkdfParamItem, CKM_AES_GCM, CKA_ENCRYPT,
                                      kAesKeyBytes));

  if (!aesKey) {
    MOZ_LOG(sLog, mozilla::LogLevel::Error,
            ("DenBrowserAttest: HKDF-SHA-384 key derivation failed."));
    return NS_ERROR_FAILURE;
  }

  // ── 11. Random 12-byte GCM IV ────────────────────────────────────────────
  uint8_t iv[12];
  if (PK11_GenerateRandom(iv, sizeof(iv)) != SECSuccess) {
    MOZ_LOG(sLog, mozilla::LogLevel::Error,
            ("DenBrowserAttest: PK11_GenerateRandom (iv) failed."));
    return NS_ERROR_FAILURE;
  }

  // ── 12. AES-256-GCM encrypt ──────────────────────────────────────────────
  CK_GCM_PARAMS gcmParams;
  gcmParams.pIv = iv;
  gcmParams.ulIvLen = sizeof(iv);
  gcmParams.ulIvBits = 96;
  gcmParams.pAAD = nullptr;
  gcmParams.ulAADLen = 0;
  gcmParams.ulTagBits = 128;

  SECItem gcmParamItem = {siBuffer, reinterpret_cast<uint8_t*>(&gcmParams),
                          sizeof(gcmParams)};

  uint32_t ptLen = static_cast<uint32_t>(plaintext.Length());
  uint32_t ctBufLen = ptLen + 16;  // plaintext + 16-byte GCM tag
  mozilla::UniquePtr<uint8_t[]> ctBuf(new uint8_t[ctBufLen]);
  uint32_t ctLen = 0;

  SECStatus rv = PK11_Encrypt(
      aesKey.get(), CKM_AES_GCM, &gcmParamItem, ctBuf.get(), &ctLen, ctBufLen,
      reinterpret_cast<const uint8_t*>(plaintext.get()), ptLen);

  if (rv != SECSuccess || ctLen != ctBufLen) {
    MOZ_LOG(sLog, mozilla::LogLevel::Error,
            ("DenBrowserAttest: AES-256-GCM encrypt failed."));
    return NS_ERROR_FAILURE;
  }

  // ── 13. Assemble token: kem_ct(1568) || IV(12) || ct+tag ─────────────────
  if (static_cast<size_t>(kemCt->len) >
      SIZE_MAX - sizeof(iv) - static_cast<size_t>(ctLen)) {
    return NS_ERROR_FAILURE;
  }
  size_t tokenLen = static_cast<size_t>(kemCt->len) + sizeof(iv) + ctLen;
  mozilla::UniquePtr<uint8_t[]> tokenBuf(new uint8_t[tokenLen]);
  uint8_t* p = tokenBuf.get();
  memcpy(p, kemCt->data, kemCt->len);
  p += kemCt->len;
  memcpy(p, iv, sizeof(iv));
  p += sizeof(iv);
  memcpy(p, ctBuf.get(), ctLen);

  // ── 14. Base64-encode and inject headers ─────────────────────────────────
  nsAutoCString tokenB64;
  nsrv = mozilla::Base64Encode(reinterpret_cast<const char*>(tokenBuf.get()),
                               tokenLen, tokenB64);
  if (NS_FAILED(nsrv)) {
    return NS_ERROR_FAILURE;
  }

  (void)aHead.SetHeader("X-DenBrowser-Ts"_ns, tsStr, false);
  (void)aHead.SetHeader("X-DenBrowser-Nonce"_ns, nonceB64, false);
  (void)aHead.SetHeader("X-DenBrowser-Token"_ns, tokenB64, false);

#ifdef XP_WIN
  nsAutoCString machineCertBase64;
  if (GetMachineCertificateBase64(machineCertBase64)) {
    (void)aHead.SetHeader("X-DenBrowser-Machine-Cert"_ns, machineCertBase64,
                          false);
  }
#endif

  return NS_OK;
}

// ── Proxy SPKI pin verification ──────────────────────────────────────────────
//
// The browser refuses to complete a TLS handshake to a proxy's domain unless
// the leaf cert's SubjectPublicKeyInfo sha384 matches the pin recorded for
// that proxy in the build-time table above.

static constexpr size_t kSpkiPinBytes = 48;

static nsresult Sha384OfLeafSpki(mozilla::Span<const uint8_t> aCertDer,
                                 uint8_t aOut[kSpkiPinBytes]) {
  if (aCertDer.IsEmpty()) return NS_ERROR_INVALID_ARG;

  SECItem certItem = {siBuffer,
                      const_cast<uint8_t*>(aCertDer.Elements()),
                      static_cast<unsigned int>(aCertDer.Length())};
  // CERT_NewTempCertificate, not CERT_DecodeDERCertificate: the latter is not
  // exported from nss3.dll (absent from security/nss/lib/nss/nss.def).
  mozilla::UniqueCERTCertificate cert(CERT_NewTempCertificate(
      CERT_GetDefaultCertDB(), &certItem, nullptr, false, true));
  if (!cert) return NS_ERROR_FAILURE;

  // As in RFC 7469, the pin covers the whole SubjectPublicKeyInfo, so re-encode it.
  SECItem* spkiDer = SEC_ASN1EncodeItem(
      nullptr, nullptr, &cert->subjectPublicKeyInfo,
      SEC_ASN1_GET(CERT_SubjectPublicKeyInfoTemplate));
  if (!spkiDer) return NS_ERROR_FAILURE;

  SECStatus rv =
      PK11_HashBuf(SEC_OID_SHA384, aOut, spkiDer->data, spkiDer->len);
  SECITEM_FreeItem(spkiDer, PR_TRUE);
  return (rv == SECSuccess) ? NS_OK : NS_ERROR_FAILURE;
}

bool VerifyProxyPin(const nsACString& aHost,
                    mozilla::Span<const uint8_t> aLeafCertDer) {
  int32_t proxyIndex = FindProxyForHost(aHost);
  if (proxyIndex < 0) return true;

  const DenProxyEntry& entry = kDenProxies[proxyIndex];
  if (!entry.mSpkiPin) {
    MOZ_LOG(sLog, mozilla::LogLevel::Warning,
            ("DenBrowserAttest: proxy \"%s\" has no TLS pin configured — "
             "host=%s is not pin-checked.",
             entry.mName, nsPromiseFlatCString(aHost).get()));
    return true;
  }

  uint8_t hash[kSpkiPinBytes];
  if (NS_FAILED(Sha384OfLeafSpki(aLeafCertDer, hash))) {
    MOZ_LOG(sLog, mozilla::LogLevel::Error,
            ("DenBrowserAttest: SPKI hashing failed for host=%s (proxy "
             "\"%s\") — pin REJECT.",
             nsPromiseFlatCString(aHost).get(), entry.mName));
    return false;
  }

  if (std::memcmp(hash, entry.mSpkiPin, sizeof(hash)) != 0) {
    MOZ_LOG(sLog, mozilla::LogLevel::Error,
            ("DenBrowserAttest: SPKI pin MISMATCH for host=%s (proxy \"%s\") "
             "— aborting TLS.",
             nsPromiseFlatCString(aHost).get(), entry.mName));
    return false;
  }
  return true;
}

bool IsProxyHost(const nsACString& aHost) {
  return FindProxyForHost(aHost) >= 0;
}

}  // namespace denbrowser
