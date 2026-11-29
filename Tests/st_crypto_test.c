#include "STCrypto.h"
#include <assert.h>
#include <string.h>

int main(void) {
    const char *body =
        "! SlopTrap Public Rule Matched Accounts (v2: account_key<TAB>count)\n"
        "! Rule: creative-ai-storytelling\n"
        "! Site: youtube\n"
        "! Classification: creative_ai\n"
        "! Tag: creative-content\n"
        "! Entries: 0\n";
    char sha[65];
    st_crypto_sha256_hex((const unsigned char *)body, strlen(body), sha);
    assert(strcmp(sha, "d863698250c303a09410f564f0956e562353c373c743f7cd940a4f8208b51129") == 0);
    return 0;
}
