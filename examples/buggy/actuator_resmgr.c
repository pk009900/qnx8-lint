#include <sys/neutrino.h>
#include <sys/sched_aps.h>

int setup_broken_qnx8_channel(void) {
    // BUG 1 & 2: Disables priority inheritance and omits _NTO_CHF_UNBLOCK
    int chid = ChannelCreate(_NTO_CHF_FIXED_PRIORITY);
    // BUG 3: Legacy QNX 7.x APS call removed in QNX SDP 8.0
    sched_aps_create_parms aps;
    SchedCtl(SCHED_APS_CREATE_PARTITION, &aps, sizeof(aps));
    return chid;
}

int sensor_srv(int coid_actuator) {
    // @qnx-ipc-target: actuator_srv
    return MsgSend(coid_actuator, "PING", 5, NULL, 0);
}

int actuator_srv(int coid_sensor) {
    // @qnx-ipc-target: sensor_srv
    return MsgSend(coid_sensor, "ACK", 4, NULL, 0);
}
