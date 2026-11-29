#import <XCTest/XCTest.h>
#import "STPolicy.h"

@interface STPolicyTests : XCTestCase
@end

@implementation STPolicyTests
- (void)testVerifiedListAndExceptions {
    NSString *suite = [NSString stringWithFormat:@"org.sloptrap.test.%@", [[NSUUID UUID] UUIDString]];
    STPolicy *policy = [[STPolicy alloc] initWithDefaultsSuite:suite];
    XCTAssertNotNil(policy);

    NSString *testPub = @"adc14011f82d1c56d956aa4f9d73d8858361a606048525e0d08c638dc75dd8c7";
    NSString *testBody = @"! SlopTrap Public Rule Matched Accounts (v2: account_key<TAB>count)\n"
                         @"! Entries: 2\n"
                         @"@spam\t5\tslop\tslop-funnel-spam\n"
                         @"@story\t5\tcreative_ai\tcreative-content\n";
    NSString *testSig = @"nbaC4bATTu7NmnaTjuDCZT7vaqRi49QwmOukfZ4TAK5Ie8qdPKcT8mP1FzHhrGehOPf7vY3gYww8YDEn3EhkDQ==";

    NSError *err = nil;
    NSUInteger added = [policy loadVerifiedListForSite:@"youtube"
                                                ruleID:@"slop-docu-essay-mill"
                                           generatedAt:@"2026-11-29T21:00:00Z"
                                       signatureBase64:testSig
                                                  body:testBody
                                          publicKeyHex:testPub
                                                 error:&err];
    XCTAssertNil(err);
    XCTAssertEqual(added, 2U);
    XCTAssertEqualObjects([policy decide:@"spam"].action, @"block");
    XCTAssertEqualObjects([policy decide:@"spam"].tag, @"slop-funnel-spam");
    XCTAssertEqualObjects([policy decide:@"story"].classification, @"creative_ai");

    NSError *tamperErr = nil;
    NSUInteger tampered = [policy loadVerifiedListForSite:@"youtube"
                                                   ruleID:@"slop-docu-essay-mill"
                                              generatedAt:@"2026-11-29T21:00:00Z"
                                          signatureBase64:testSig
                                                     body:[testBody stringByAppendingString:@"@evil\t9\n"]
                                             publicKeyHex:testPub
                                                    error:&tamperErr];
    XCTAssertEqual(tampered, (NSUInteger)NSNotFound);
    XCTAssertNotNil(tamperErr);

    XCTAssertTrue([policy setException:@"allow" forAccount:@"spam"]);
    XCTAssertEqualObjects([policy decide:@"spam"].action, @"allow");
}
@end
