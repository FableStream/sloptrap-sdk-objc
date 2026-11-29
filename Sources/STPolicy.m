#import "STPolicy.h"
#import "STCrypto.h"

NSString * const STAttributionText = @"Powered by SlopTrap";
NSString * const STAttributionURL = @"https://sloptrap.github.io/";
NSString * const STOfficialListPublicKey = @"303607bb2fc5bdebbb50021d3480d59da127d5c40122785ff4b6e228be54b3e1";
NSErrorDomain const STErrorDomain = @"org.sloptrap.STPolicy";

@implementation STDecision
- (instancetype)initWithAction:(NSString *)action
                classification:(NSString *)classification
                           tag:(NSString *)tag
                        source:(NSString *)source {
    if ((self = [super init])) {
        _action = [action copy];
        _classification = [classification copy];
        _tag = [tag copy];
        _source = [source copy];
    }
    return self;
}
@end

@interface STPolicy ()
@property (nonatomic, strong) NSMutableDictionary<NSString *, NSDictionary *> *entries;
@property (nonatomic, strong) NSUserDefaults *defaults;
@end

@implementation STPolicy

+ (NSDictionary<NSString *, NSString *> *)tagClassifications {
    static NSDictionary<NSString *, NSString *> *catalog;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        catalog = @{
            @"creative-content": @"creative_ai",
            @"creative-animation": @"creative_ai",
            @"ai-assisted-creator": @"creative_ai",
            @"slop-documentary": @"slop",
            @"slop-info-channel": @"slop",
            @"slop-news-chyron": @"slop",
            @"slop-hijacked-necro": @"slop",
            @"slop-clone-farm": @"slop",
            @"slop-clip-mill": @"slop",
            @"slop-image-mill": @"slop",
            @"slop-funnel-spam": @"slop",
            @"slop-deceptive-fake": @"slop",
            @"slop-general": @"slop",
            @"human-creator": @"clean",
        };
    });
    return catalog;
}

- (nullable instancetype)initWithDefaultsSuite:(NSString *)suiteName {
    if ((self = [super init])) {
        _entries = [NSMutableDictionary dictionary];
        _defaults = [[NSUserDefaults alloc] initWithSuiteName:suiteName];
        if (!_defaults) return nil;
    }
    return self;
}

+ (NSString *)normalizeAccount:(nullable NSString *)account {
    NSString *value = [account stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (!value || value.length == 0 || value.length > 101 || [value containsString:@"/"]) return @"";
    if ([value hasPrefix:@"UC"] && value.length >= 20) return value;
    NSString *handle = [[value hasPrefix:@"@"] ? value : [@"@" stringByAppendingString:value] lowercaseString];
    return handle.length <= 101 ? handle : @"";
}

+ (nullable NSDictionary<NSString *, NSDictionary *> *)parseRows:(NSString *)body {
    if (!body || [body lengthOfBytesUsingEncoding:NSUTF8StringEncoding] > 8 * 1024 * 1024) return nil;
    NSMutableDictionary<NSString *, NSDictionary *> *parsed = [NSMutableDictionary dictionary];
    NSCharacterSet *space = [NSCharacterSet whitespaceAndNewlineCharacterSet];
    NSCharacterSet *nonDigits = [[NSCharacterSet decimalDigitCharacterSet] invertedSet];
    NSDictionary<NSString *, NSString *> *catalog = [self tagClassifications];

    for (NSString *raw in [body componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
        NSString *line = [raw stringByTrimmingCharactersInSet:space];
        if (!line.length || [line hasPrefix:@"!"] || [line hasPrefix:@"#"]) continue;
        NSArray<NSString *> *parts = [[line componentsSeparatedByCharactersInSet:space]
            filteredArrayUsingPredicate:[NSPredicate predicateWithBlock:^BOOL(NSString *val, NSDictionary *b) {
                return val.length > 0;
            }]];
        if (!parts.count) continue;
        NSString *key = [STPolicy normalizeAccount:parts[0]];
        if (!key.length) continue;

        NSUInteger count = 1;
        if (parts.count > 1) {
            NSString *countStr = parts[1];
            if ([countStr rangeOfCharacterFromSet:nonDigits].location != NSNotFound) continue;
            NSScanner *scan = [NSScanner scannerWithString:countStr];
            unsigned long long n = 0;
            if (![scan scanUnsignedLongLong:&n] || !scan.isAtEnd || n < 1ULL || n > 1000000000ULL) continue;
            count = (NSUInteger)n;
        }

        NSString *cls = (parts.count > 2 && [parts[2] isEqualToString:@"creative_ai"]) ? @"creative_ai" : @"slop";
        NSString *fallback = [cls isEqualToString:@"creative_ai"] ? @"creative-content" : @"slop-general";
        NSString *cand = parts.count > 3 ? parts[3] : @"";
        NSString *tag = [catalog[cand] isEqualToString:cls] ? cand : fallback;

        NSDictionary *old = parsed[key];
        if (!old || count > [old[@"count"] unsignedIntegerValue]) {
            parsed[key] = @{ @"count": @(count), @"classification": cls, @"tag": tag };
        }
        if (parsed.count >= 200000) break;
    }
    return parsed;
}

static BOOL decodeHex32(NSString *hex, unsigned char outKey[32]) {
    if (!hex || hex.length != 64) return NO;
    const char *cstr = [hex UTF8String];
    if (!cstr || strlen(cstr) != 64) return NO;
    for (int i = 0; i < 32; i++) {
        char hi = cstr[i * 2], lo = cstr[i * 2 + 1];
        int hv = (hi >= '0' && hi <= '9') ? hi - '0' : (hi >= 'a' && hi <= 'f') ? hi - 'a' + 10 : -1;
        int lv = (lo >= '0' && lo <= '9') ? lo - '0' : (lo >= 'a' && lo <= 'f') ? lo - 'a' + 10 : -1;
        if (hv < 0 || lv < 0) return NO;
        outKey[i] = (unsigned char)((hv << 4) | lv);
    }
    return YES;
}

- (NSUInteger)mergeParsed:(NSDictionary<NSString *, NSDictionary *> *)parsed {
    NSUInteger added = 0;
    for (NSString *key in parsed) {
        NSDictionary *entry = parsed[key];
        NSDictionary *old = self.entries[key];
        if (!old || [entry[@"count"] unsignedIntegerValue] > [old[@"count"] unsignedIntegerValue]) {
            self.entries[key] = entry;
            added++;
        }
        if (self.entries.count >= 200000) break;
    }
    return added;
}

- (NSUInteger)loadVerifiedListForSite:(NSString *)site
                               ruleID:(NSString *)ruleID
                          generatedAt:(NSString *)generatedAt
                      signatureBase64:(NSString *)signatureBase64
                                 body:(NSString *)body
                         publicKeyHex:(nullable NSString *)publicKeyHex
                                error:(NSError * _Nullable * _Nullable)error {
    if (![@[@"youtube", @"tiktok", @"pinterest"] containsObject:site] ||
        [ruleID rangeOfString:@"^[a-z0-9][a-z0-9_-]{1,63}$" options:NSRegularExpressionSearch].location == NSNotFound) {
        if (error) *error = [NSError errorWithDomain:STErrorDomain code:1 userInfo:@{NSLocalizedDescriptionKey: @"Invalid site or ruleID"}];
        return NSNotFound;
    }
    unsigned char pubBytes[32];
    NSString *effectiveHex = publicKeyHex ?: STOfficialListPublicKey;
    NSData *sigData = [[NSData alloc] initWithBase64EncodedString:signatureBase64 options:0];
    if (!decodeHex32(effectiveHex, pubBytes) || !sigData || sigData.length != 64) {
        if (error) *error = [NSError errorWithDomain:STErrorDomain code:2 userInfo:@{NSLocalizedDescriptionKey: @"Invalid Ed25519 key or signature"}];
        return NSNotFound;
    }
    NSDictionary<NSString *, NSDictionary *> *parsed = [STPolicy parseRows:body];
    if (!parsed) {
        if (error) *error = [NSError errorWithDomain:STErrorDomain code:3 userInfo:@{NSLocalizedDescriptionKey: @"List body too large"}];
        return NSNotFound;
    }
    NSData *bodyData = [body dataUsingEncoding:NSUTF8StringEncoding];
    char shaHex[65];
    st_crypto_sha256_hex((const unsigned char *)bodyData.bytes, bodyData.length, shaHex);
    NSString *msgStr = [NSString stringWithFormat:@"sloptrap-list-item-v2\n%@\t%@\tlists/%@/%@.txt\t%lu\t%s\t%@",
                        site, ruleID, site, ruleID, (unsigned long)parsed.count, shaHex, generatedAt];
    NSData *msgData = [msgStr dataUsingEncoding:NSUTF8StringEncoding];
    int verified = st_crypto_verify_ed25519(
        pubBytes,
        (const unsigned char *)msgData.bytes,
        msgData.length,
        (const unsigned char *)sigData.bytes
    );
    if (verified != 1) {
        if (error) *error = [NSError errorWithDomain:STErrorDomain code:4 userInfo:@{NSLocalizedDescriptionKey: @"Ed25519 signature or SHA-256 digest mismatch"}];
        return NSNotFound;
    }
    return [self mergeParsed:parsed];
}

- (NSUInteger)loadList:(NSString *)body {
    NSDictionary<NSString *, NSDictionary *> *parsed = [STPolicy parseRows:body];
    return parsed ? [self mergeParsed:parsed] : 0;
}

- (STDecision *)decide:(NSString *)account {
    NSString *key = [STPolicy normalizeAccount:account];
    NSString *choice = [self.defaults stringForKey:[@"sloptrap.exception." stringByAppendingString:key]];
    if ([choice isEqualToString:@"allow"]) {
        return [[STDecision alloc] initWithAction:@"allow" classification:@"clean" tag:@"human-creator" source:@"local_exception"];
    }
    if ([choice isEqualToString:@"block"]) {
        return [[STDecision alloc] initWithAction:@"block" classification:@"slop" tag:@"slop-general" source:@"local_exception"];
    }
    NSDictionary *hit = self.entries[key];
    if (!hit) {
        return [[STDecision alloc] initWithAction:@"allow" classification:@"clean" tag:@"human-creator" source:@"none"];
    }
    NSString *cls = hit[@"classification"];
    return [[STDecision alloc] initWithAction:[cls isEqualToString:@"creative_ai"] ? @"allow" : @"block"
                               classification:cls
                                          tag:hit[@"tag"]
                                       source:@"list"];
}

- (BOOL)setException:(NSString *)choice forAccount:(NSString *)account {
    NSString *key = [STPolicy normalizeAccount:account];
    if (!key.length || ![@[@"allow", @"block", @"inherit"] containsObject:choice]) return NO;
    NSString *prefKey = [@"sloptrap.exception." stringByAppendingString:key];
    if ([choice isEqualToString:@"inherit"]) [self.defaults removeObjectForKey:prefKey];
    else [self.defaults setObject:choice forKey:prefKey];
    return YES;
}

@end
