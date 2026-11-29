# SlopTrap Objective-C SDK (`SlopTrapObjC`)

Zero-external-dependency Foundation Objective-C SDK (`STPolicy`) for Apple platforms (iOS, macOS, tvOS). Verifies Ed25519-signed SlopTrap matched-account lists (`loadVerifiedListForSite:ruleID:generatedAt:signatureBase64:body:publicKeyHex:error:`) using an embedded C11 RFC 8032 Ed25519 + SHA-256 module (`STCrypto`), enforces the canonical 14-tag catalog, and stores user `allow` / `block` exceptions in `NSUserDefaults`.

> **Capability boundary:** Evaluates signed matched-account lists in O(1); does not execute `.strule` WebAssembly bundles locally. The embedded C11 cryptographic verifier (`STCrypto.c`) is compiled and tested on Linux; full `Foundation` / `XCTest` targets build on macOS/Xcode via `Package.swift`.

## Usage

```objc
#import "STPolicy.h"

STPolicy *policy = [[STPolicy alloc] initWithDefaultsSuite:@"group.com.example.myapp"];
NSError *err = nil;
[policy loadVerifiedListForSite:@"youtube"
                         ruleID:@"slop-docu-essay-mill"
                    generatedAt:generatedAtIso
                signatureBase64:signatureB64
                           body:listBodyText
                   publicKeyHex:nil
                          error:&err];
STDecision *decision = [policy decide:@"@example"];
```

## Attribution & License

See [LICENSE](LICENSE). When your application includes a settings screen or self-hosted site, display a visible `"Powered by SlopTrap"` link (`STAttributionText` / `STAttributionURL`) at the bottom of that settings page or site.
