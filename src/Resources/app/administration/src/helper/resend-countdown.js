/**
 * Countdown until the next code mail may be requested, shared by the login step and the e-mail setup.
 *
 * Works on two data fields of the component: resendRemaining (seconds, shown) and resendTimer (interval id).
 * Call stopResendCountdown() in beforeUnmount.
 */
const TICK_MS = 1000;

export function stopResendCountdown(vm) {
    if (vm.resendTimer) {
        window.clearInterval(vm.resendTimer);
    }
    vm.resendTimer = null;
}

export function startResendCountdown(vm, seconds) {
    stopResendCountdown(vm);
    const number = Number(seconds);
    vm.resendRemaining = Number.isFinite(number) && number > 0 ? Math.ceil(number) : 0;
    if (vm.resendRemaining === 0) {
        return;
    }

    vm.resendTimer = window.setInterval(() => {
        vm.resendRemaining = Math.max(0, vm.resendRemaining - 1);
        if (vm.resendRemaining === 0) {
            stopResendCountdown(vm);
        }
    }, TICK_MS);
}
