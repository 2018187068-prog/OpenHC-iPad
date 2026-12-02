#include "../theos/fe35-control-bridge.h"
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdio.h>
#include <string.h>

static size_t make_record(uint8_t *out,size_t id_size,size_t key_size) {
    size_t at=0;out[at++]=1;out[at++]=(uint8_t)id_size;
    for(size_t i=0;i<id_size;i++)out[at++]=(uint8_t)('A'+i%26);
    for(size_t part=0;part<3;part++) {
        out[at++]=(uint8_t)key_size;
        for(size_t i=0;i<key_size;i++)out[at++]=(uint8_t)(part*67+i+1);
    }
    return at;
}
static void expect_invalid(const uint8_t *record,size_t size) {
    fe35_bridge_input out;memset(&out,0xa5,sizeof(out));
    assert(!fe35_bridge_input_decode(record,size,&out));
    const uint8_t *bytes=(const uint8_t *)&out;
    for(size_t i=0;i<sizeof(out);i++)assert(bytes[i]==0);
}
int main(void) {
    uint8_t record[FE35_BRIDGE_INPUT_MAX+1]={0};fe35_bridge_input out;
    size_t size=make_record(record,1,1); /* Preserve legacy 1-byte key acceptance. */
    assert(fe35_bridge_input_decode(record,size,&out));
    assert(!strcmp(out.device_id,"A") && out.root_key_size==1 && out.const_a_size==1 && out.const_b_size==1);
    size=make_record(record,128,64); /* Maximum legacy fields fit the bounded record. */
    assert(size<=FE35_BRIDGE_INPUT_MAX && fe35_bridge_input_decode(record,size,&out));
    assert(strlen(out.device_id)==128 && out.root_key_size==64 && out.const_a_size==64 && out.const_b_size==64);
    assert(out.root_key[0]==1 && out.const_a[0]==68 && out.const_b[0]==135);
    expect_invalid(record,size-1); /* Truncated final field. */
    record[size]=0;expect_invalid(record,size+1); /* Trailing byte. */
    size=make_record(record,3,16);record[0]=2;expect_invalid(record,size); /* Wrong version. */
    size=make_record(record,3,16);record[2]=0;expect_invalid(record,size); /* Embedded identifier NUL. */
    size=make_record(record,3,16);record[5]=0;expect_invalid(record,size); /* Empty first key. */
    size=make_record(record,3,16);record[5]=65;expect_invalid(record,size); /* Above legacy field bound. */
    expect_invalid(record,0);
    expect_invalid(record,sizeof(record)); /* Above the fixed record bound. */
    uint8_t secret[19];memset(secret,0x5a,sizeof(secret));fe35_bridge_input_wipe(secret,sizeof(secret));
    for(size_t i=0;i<sizeof(secret);i++)assert(secret[i]==0);
    puts("FE35_V1_DECODE_OPTIMIZED_CASES_OK=10;MAX_ID_AND_LEGACY_KEY_LENGTHS;FAILURE_OUTPUT_ZERO;VOLATILE_WIPE");
    return 0;
}
