#ifndef TEST_H
#define TEST_H

#include <stdbool.h>
#include <stdint.h>

#include "radio.h"

#define TEST_MAX_PROBES 16u

typedef struct
{
    uint64_t probes_attempted;
    uint64_t packets_sent;
    uint64_t packets_received;
    uint64_t packets_failed;
    uint64_t protocol_bytes_sent;
    uint64_t total_bytes_sent;
    uint64_t latency_total_us;
    uint64_t latency_samples;
    uint64_t tampered_packets_sent;
    uint64_t failure_at_us;
    uint64_t recovery_at_us;
    bool failure_recorded;
    bool recovery_recorded;
} test_metrics_t;

void test_metrics_init(test_metrics_t *metrics);

/* Start a direct-peer probe run on node A. Call on Core 1 while the shared
 * network/FTP lock is held. Valid probes wait up to five seconds for a reply;
 * deliberately invalid-CRC probes are sent without waiting for one. */
bool test_node_a_start(test_metrics_t *metrics,
                       uint32_t source,
                       uint32_t destination,
                       e32_t *radio,
                       ftp_client_t *ftp,
                       uint8_t probe_count);

/* Advance the sequential probe run. Returns true while probes remain active. */
bool test_node_a_service(void);

/* Start a recovery measurement immediately after failed_node goes down.
 * The retry route is found with Find_Shortest_Global_Route_Avoiding(). */
bool test_node_a_start_recovery(test_metrics_t *metrics,
                                uint32_t source,
                                uint32_t destination,
                                uint32_t failed_node,
                                e32_t *radio,
                                ftp_client_t *ftp);

/* Resolve a reply's radio hop while the shared W5500 network lock is held. */
bool test_node_b_resolve_reply_hop(ftp_client_t *ftp,
                                   uint32_t next_hop_global_address,
                                   uint16_t *next_hop_local_address);

/* Node B calls this for a valid probe after resolving the return radio hop.
 * Invalid-CRC probes are rejected by the decoder before packet dispatch. */
bool test_node_b_handle_probe(uint32_t local_address,
                              uint16_t next_hop_local_address,
                              e32_t *radio,
                              const radio_packet_t *probe);

/* Node B periodically calls this to print the decoder's invalid-probe count
 * once all packets arrive or the run has been idle for the reply timeout. */
void test_node_b_service(void);

/* Node A's dispatcher calls this for a reply matching an outstanding probe. */
bool test_node_a_handle_reply(const radio_packet_t *reply);

/* Record recovery boundaries after the test controller detects failure and
 * confirms a successful retransmission through an alternate path. */
bool test_node_a_record_failure(test_metrics_t *metrics,
                                uint64_t failure_at_us);
bool test_node_a_record_retransmission(test_metrics_t *metrics,
                                       uint64_t retransmission_at_us);

/* Rates are fractions from 0.0 to 1.0; zero is returned for empty samples. */
double test_metrics_delivery_rate(const test_metrics_t *metrics);
double test_metrics_average_latency_us(const test_metrics_t *metrics);
double test_metrics_protocol_overhead(const test_metrics_t *metrics);
bool test_metrics_recovery_time_us(const test_metrics_t *metrics,
                                   uint64_t *recovery_time_us);

void test_metrics_print(const test_metrics_t *metrics);

#endif