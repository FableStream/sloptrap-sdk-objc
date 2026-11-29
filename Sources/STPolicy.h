#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT NSString * const STAttributionText;
FOUNDATION_EXPORT NSString * const STAttributionURL;
FOUNDATION_EXPORT NSString * const STOfficialListPublicKey;
FOUNDATION_EXPORT NSErrorDomain const STErrorDomain;

@interface STDecision : NSObject
@property (nonatomic, copy, readonly) NSString *action;
@property (nonatomic, copy, readonly) NSString *classification;
@property (nonatomic, copy, readonly) NSString *tag;
@property (nonatomic, copy, readonly) NSString *source;
- (instancetype)initWithAction:(NSString *)action
                classification:(NSString *)classification
                           tag:(NSString *)tag
                        source:(NSString *)source;
@end

/// Cryptographically verified SlopTrap matched-list policy with NSUserDefaults user overrides.
@interface STPolicy : NSObject
- (nullable instancetype)initWithDefaultsSuite:(NSString *)suiteName;
+ (NSString *)normalizeAccount:(nullable NSString *)account;

/// Verifies the Ed25519 `sloptrap-list-item-v2` signature and SHA-256 digest before loading entries.
/// Pass nil for `publicKeyHex` to use `STOfficialListPublicKey`. Returns NSNotFound on verification failure.
- (NSUInteger)loadVerifiedListForSite:(NSString *)site
                               ruleID:(NSString *)ruleID
                          generatedAt:(NSString *)generatedAt
                      signatureBase64:(NSString *)signatureBase64
                                 body:(NSString *)body
                         publicKeyHex:(nullable NSString *)publicKeyHex
                                error:(NSError * _Nullable * _Nullable)error;

/// Loads a pre-authenticated local list body (prefer `loadVerifiedListForSite:...` for network updates).
- (NSUInteger)loadList:(NSString *)body;

- (STDecision *)decide:(NSString *)account;
- (BOOL)setException:(NSString *)choice forAccount:(NSString *)account; // allow, block, inherit
@end

NS_ASSUME_NONNULL_END
