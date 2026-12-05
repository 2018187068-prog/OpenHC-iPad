#import <UIKit/UIKit.h>
NS_ASSUME_NONNULL_BEGIN
/* Consumer contract only. The independent input grant holder supplies these on
 * main, bound to the original attempt. Completion means the downstream slot
 * is drained (YES) or terminal/discarded (NO), not merely staged. Never retry.
 * The issuer must revoke on independent capability loss, even when idle.
 * Revocation synchronously disables the grant and discards any unsent input. */
typedef BOOL (^OHCProjectionInputReady)(void);
typedef void (^OHCProjectionInputSubmit)(int32_t action,double x,double y,void (^complete)(BOOL drained));
@interface OHCProjectionSurface : UIView
- (BOOL)bindInputWithRect:(CGRect (^)(void))rect ready:(OHCProjectionInputReady)ready
    submit:(OHCProjectionInputSubmit)submit revoke:(dispatch_block_t)revoke;
- (void)revokeInput;
@end
NS_ASSUME_NONNULL_END
