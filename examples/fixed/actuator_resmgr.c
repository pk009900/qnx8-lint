#include <sys/neutrino.h>
#include <sched.h>

int setup_clean_qnx8_channel(void) {
    // Clean QNX 8.0: Priority inheritance enabled + deterministic unblock
    int chid = ChannelCreate(_NTO_CHF_UNBLOCK);
    struct sched_param sp = { .sched_priority = 25, .sched_ss_low_priority = 10, .sched_ss_max_repl = 4 };
    sched_setscheduler(0, SCHED_SPORADIC, &sp);
    return chid;
}

int sensor_srv(int coid_actuator) {
    // Upward async pulse avoids circular MsgSend() deadlock
    return MsgSendPulse(coid_actuator, 40, _PULSE_CODE_MINAVAIL, 1);
}
