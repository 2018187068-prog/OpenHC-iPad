#pragma once
#include <mach/mach.h>
#include <stdbool.h>
#include <stdint.h>

#ifndef OPENHC_MACH_RENDEZVOUS_IDENTITY
#error Receipt identity is for the isolated candidate only.
#endif

typedef enum {
    OHC_IDENTITY_NO_MESSAGE,
    OHC_IDENTITY_MATCH,
    OHC_IDENTITY_MISMATCH,
    OHC_IDENTITY_SPI_DENIED,
} ohc_identity_result;

typedef struct {
    unsigned char hash[20];
    bool configured;
    ohc_identity_result last;
} ohc_receipt_identity;

bool ohc_identity_load(ohc_receipt_identity *identity, bool expect_responder);
bool ohc_identity_check(const audit_token_t *sender, void *context);
