#ifndef OHC_DEMO_NETWORK_INPUT_H
#define OHC_DEMO_NETWORK_INPUT_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Fixed-size private local IPC. An SSID is at most 32 octets; allow up to
 * 64 for the network secret. Bytes are verbatim UTF-8, never journaled. */
enum { DEMO_NETWORK_UNSET, DEMO_NETWORK_CONFIGURED, DEMO_NETWORK_UNAVAILABLE, DEMO_NETWORK_INVALID };
typedef struct {
    uint8_t state, name_len, passphrase_len;
    uint8_t name[32], passphrase[64];
} demo_network_input;

static inline void demo_network_wipe(demo_network_input *input) {
    volatile uint8_t *bytes=(volatile uint8_t *)input;
    for(size_t i=0;i<sizeof(*input);i++)bytes[i]=0;
}

static inline bool demo_network_field(const uint8_t *field,size_t used,size_t capacity) {
    if(used>capacity)return false;
    for(size_t i=0;i<capacity;i++)if((field[i]!=0)!=(i<used))return false;
    return true;
}

static inline bool demo_network_valid(const demo_network_input *input) {
    return input->state<=DEMO_NETWORK_INVALID &&
        (input->state==DEMO_NETWORK_CONFIGURED ? input->name_len && input->passphrase_len :
                                                !input->name_len && !input->passphrase_len) &&
        demo_network_field(input->name,input->name_len,sizeof(input->name)) &&
        demo_network_field(input->passphrase,input->passphrase_len,sizeof(input->passphrase));
}

static inline void demo_network_pack(demo_network_input *out,const void *name,size_t name_len,
    const void *passphrase,size_t passphrase_len) {
    demo_network_wipe(out);
    out->state=DEMO_NETWORK_INVALID;
    if(!name || !name_len || name_len>sizeof(out->name) || memchr(name,0,name_len) ||
       !passphrase || !passphrase_len || passphrase_len>sizeof(out->passphrase) ||
       memchr(passphrase,0,passphrase_len))return;
    out->state=DEMO_NETWORK_CONFIGURED;
    out->name_len=(uint8_t)name_len;
    out->passphrase_len=(uint8_t)passphrase_len;
    memcpy(out->name,name,name_len);
    memcpy(out->passphrase,passphrase,passphrase_len);
}

/* Only these non-secret, terminal denial codes flow back from Owner. */
enum { DEMO_NETWORK_DENIED_UNSET=1, DEMO_NETWORK_DENIED_INPUT, DEMO_NETWORK_DENIED_INVALID,
       DEMO_NETWORK_DENIED_BASELINE, DEMO_NETWORK_DENIED_PLATFORM };
#endif
