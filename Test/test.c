#include "test.h"

#include <stdio.h>
#include <string.h>

#include "pico/stdlib.h"

#define TEST_PROBE_MARKER_SIZE 4u
#define TEST_PROBE_PAYLOAD_SIZE 7u
#define TEST_ACK_TIMEOUT_US 5000000u
#define TEST_REPLY_HOP_CACHE_US (TEST_ACK_TIMEOUT_US + 1000000u)
#define TEST_INTER_PROBE_GAP_US 100000u
#define TEST_REPLY_DELAY_MS 1000u
#define TEST_RECEIVER_IDLE_US (TEST_ACK_TIMEOUT_US + 1000000u)

static const uint8_t test_probe_marker[TEST_PROBE_MARKER_SIZE] = {
    'T', 'S', 'T', '1'
};

typedef struct
{
    uint16_t sequence;
    uint64_t sent_at_us;
    bool recovery_probe;
    bool in_use;
} test_pending_probe_t;

static test_pending_probe_t pending_probes[TEST_MAX_PROBES];
static test_metrics_t *active_metrics;
static uint32_t active_source;
static uint32_t active_destination;
static uint16_t next_test_sequence;
static bool sequential_run_active;
static uint8_t sequential_probe_count;
static uint32_t sequential_route[RADIO_MAX_ROUTE_ADDRESSES];
static uint8_t sequential_route_length;
static uint16_t sequential_first_hop_local_address;
static e32_t *sequential_radio;
static uint64_t sequential_next_send_at_us;
static bool reply_hop_cache_valid;
static uint32_t reply_hop_cache_global_address;
static uint16_t reply_hop_cache_local_address;
static uint64_t reply_hop_cache_updated_at_us;
static bool receiver_test_active;
static uint8_t receiver_expected_packets;
static uint8_t receiver_expected_tampered_packets;
static uint8_t receiver_valid_packets;
static uint16_t receiver_valid_probe_mask;
static uint32_t receiver_last_rejection_count;
static uint64_t receiver_last_activity_us;

static bool route_contains(const uint32_t *route,
                           uint8_t route_length,
                           uint32_t address)
{
    for (uint8_t i = 0; i < route_length; ++i)
    {
        if (route[i] == address)
            return true;
    }

    return false;
}

static uint8_t test_tampered_packet_count(uint8_t packet_count)
{
    return (uint8_t)((packet_count + 2u) / 4u);
}

static bool test_packet_index_is_tampered(uint8_t packet_index,
                                          uint8_t packet_count,
                                          uint8_t tampered_count)
{
    return ((uint16_t)(packet_index + 1u) * tampered_count) / packet_count >
           ((uint16_t)packet_index * tampered_count) / packet_count;
}

static bool test_node_a_send_probe(test_metrics_t *metrics,
                                   const uint32_t *route,
                                   uint8_t route_length,
                                   uint16_t first_hop_local_address,
                                   bool recovery_probe,
                                   bool tampered,
                                   uint8_t total_probe_count,
                                   uint8_t tampered_probe_count,
                                   uint8_t probe_index,
                                   e32_t *radio)
{
    ++metrics->probes_attempted;

    uint8_t pending_slot = TEST_MAX_PROBES;
    if (!tampered)
    {
        for (uint8_t i = 0; i < TEST_MAX_PROBES; ++i)
        {
            if (!pending_probes[i].in_use)
            {
                pending_slot = i;
                break;
            }
        }
        if (pending_slot == TEST_MAX_PROBES)
        {
            ++metrics->packets_failed;
            return false;
        }
    }

    ++next_test_sequence;
    if (next_test_sequence == 0)
        ++next_test_sequence;

    radio_packet_t probe;
    uint8_t encoded[RADIO_MAX_PACKET_SIZE];
    uint8_t payload[TEST_PROBE_PAYLOAD_SIZE] = {
        test_probe_marker[0],
        test_probe_marker[1],
        test_probe_marker[2],
        test_probe_marker[3],
        total_probe_count,
        tampered_probe_count,
        probe_index
    };
    if (!radio_packet_create(&probe,
                             route[0],
                             route[route_length - 1u],
                             RADIO_CMD_TEST_PROBE,
                             0,
                             next_test_sequence) ||
        !radio_packet_set_path(&probe, route, route_length) ||
        !radio_packet_set_data(&probe,
                               payload,
                               sizeof(payload)))
    {
        ++metrics->packets_failed;
        return false;
    }

    uint16_t encoded_length = radio_packet_encode(&probe,
                                                   encoded,
                                                   sizeof(encoded));
    if (encoded_length == 0)
    {
        ++metrics->packets_failed;
        return false;
    }

    uint64_t sent_at_us = to_us_since_boot(get_absolute_time());
    if (tampered)
    {
        uint16_t payload_offset = encoded_length -
                                  RADIO_PACKET_CRC_SIZE -
                                  probe.length;
        encoded[payload_offset] ^= 0x01u;
        e32_send_fixed(radio,
                       first_hop_local_address,
                       0,
                       encoded,
                       encoded_length);
    }
    else if (!radio_send_packet(radio, &probe, first_hop_local_address, 0))
    {
        ++metrics->packets_failed;
        return false;
    }

    if (!tampered)
    {
        pending_probes[pending_slot].sequence = probe.sequence;
        pending_probes[pending_slot].sent_at_us = sent_at_us;
        pending_probes[pending_slot].recovery_probe = recovery_probe;
        pending_probes[pending_slot].in_use = true;
    }
    ++metrics->packets_sent;
    metrics->total_bytes_sent += encoded_length;
    metrics->protocol_bytes_sent += encoded_length -
                                    TEST_PROBE_PAYLOAD_SIZE;
    if (tampered)
        ++metrics->tampered_packets_sent;
    return true;
}

void test_metrics_init(test_metrics_t *metrics)
{
    if (metrics != NULL)
        memset(metrics, 0, sizeof(*metrics));
}

bool test_node_a_start(test_metrics_t *metrics,
                       uint32_t source,
                       uint32_t destination,
                       e32_t *radio,
                       ftp_client_t *ftp,
                       uint8_t probe_count)
{
    if (metrics == NULL || radio == NULL || ftp == NULL ||
        source == 0 || destination == 0 || source == destination ||
        probe_count == 0 || probe_count > TEST_MAX_PROBES)
        return false;

    uint32_t route[RADIO_MAX_ROUTE_ADDRESSES];
    uint8_t route_length = 0;
    uint16_t first_hop_local_address;

    if (!Find_Shortest_Global_Route(source,
                                    destination,
                                    ftp,
                                    route,
                                    &route_length))
        return false;

    if (route_length != 2)
    {
        printf("[TEST] Invalid-CRC probes require the peer to be a direct "
               "radio neighbor\n");
        return false;
    }

    if (route[0] != source ||
        route[route_length - 1u] != destination ||
        !radio_find_neighbor_local_address(ftp,
                                           route[1],
                                           &first_hop_local_address))
        return false;

    uint8_t tampered_count = test_tampered_packet_count(probe_count);
    if (probe_count < 4 ||
        (uint16_t)tampered_count * 100u < (uint16_t)probe_count * 20u ||
        (uint16_t)tampered_count * 100u > (uint16_t)probe_count * 30u)
    {
        printf("[TEST] Probe count must allow 20-30%% intentional invalid-CRC "
               "frames\n");
        return false;
    }

    test_metrics_init(metrics);
    memset(pending_probes, 0, sizeof(pending_probes));
    active_metrics = metrics;
    active_source = source;
    active_destination = destination;
    sequential_run_active = true;
    sequential_probe_count = probe_count;
    memcpy(sequential_route, route, route_length * sizeof(route[0]));
    sequential_route_length = route_length;
    sequential_first_hop_local_address = first_hop_local_address;
    sequential_radio = radio;
    sequential_next_send_at_us = to_us_since_boot(get_absolute_time());

    printf("[TEST] Sending probes directly to the peer; %u of %u will "
           "have intentionally invalid CRCs\n",
           (unsigned)test_tampered_packet_count(probe_count),
           (unsigned)probe_count);
    return true;
}

bool test_node_a_service(void)
{
    if (!sequential_run_active || active_metrics == NULL)
        return false;

    uint64_t now_us = to_us_since_boot(get_absolute_time());
    if (pending_probes[0].in_use)
    {
        uint64_t reply_deadline_us =
            pending_probes[0].sent_at_us + TEST_ACK_TIMEOUT_US;
        if (now_us < reply_deadline_us)
            return true;

        printf("[TEST] Probe %llu/%u timed out; marking failed\n",
               (unsigned long long)active_metrics->probes_attempted,
               (unsigned)sequential_probe_count);
        pending_probes[0].in_use = false;
        ++active_metrics->packets_failed;
        sequential_next_send_at_us = reply_deadline_us;
    }

    if (active_metrics->probes_attempted >= sequential_probe_count)
    {
        sequential_run_active = false;
        return false;
    }

    if (now_us < sequential_next_send_at_us)
        return true;

    uint8_t probe_index = (uint8_t)active_metrics->probes_attempted;
    uint8_t tampered_count =
        test_tampered_packet_count(sequential_probe_count);
    bool tampered =
        test_packet_index_is_tampered(probe_index,
                                      sequential_probe_count,
                                      tampered_count);
    bool sent = test_node_a_send_probe(active_metrics,
                                      sequential_route,
                                      sequential_route_length,
                                      sequential_first_hop_local_address,
                                      false,
                                      tampered,
                                      sequential_probe_count,
                                      tampered_count,
                                      probe_index,
                                      sequential_radio);
    if (sent)
    {
        if (tampered)
        {
            sequential_next_send_at_us =
                to_us_since_boot(get_absolute_time()) +
                TEST_INTER_PROBE_GAP_US;
            printf("[TEST TX] Probe %u/%u sent with intentionally invalid "
                   "CRC; no reply expected\n",
                   (unsigned)(probe_index + 1u),
                   (unsigned)sequential_probe_count);
        }
        else
        {
            sequential_next_send_at_us =
                pending_probes[0].sent_at_us + TEST_ACK_TIMEOUT_US;
            printf("[TEST TX] Probe %u/%u sent; waiting up to 5 seconds "
                   "for reply\n",
                   (unsigned)(probe_index + 1u),
                   (unsigned)sequential_probe_count);
        }
    }
    else
    {
        sequential_next_send_at_us =
            to_us_since_boot(get_absolute_time()) + TEST_ACK_TIMEOUT_US;
        printf("[TEST] Probe %llu/%u could not be sent; marking failed\n",
               (unsigned long long)active_metrics->probes_attempted,
               (unsigned)sequential_probe_count);
    }

    return true;
}

bool test_node_a_start_recovery(test_metrics_t *metrics,
                                uint32_t source,
                                uint32_t destination,
                                uint32_t failed_node,
                                e32_t *radio,
                                ftp_client_t *ftp)
{
    if (metrics == NULL || radio == NULL || ftp == NULL ||
        source == 0 || destination == 0 || failed_node == 0 ||
        source == destination || failed_node == source ||
        failed_node == destination)
        return false;

    sequential_run_active = false;
    test_metrics_init(metrics);
    uint64_t failure_at_us = to_us_since_boot(get_absolute_time());
    if (!test_node_a_record_failure(metrics, failure_at_us))
        return false;

    uint32_t alternate_route[RADIO_MAX_ROUTE_ADDRESSES];
    uint8_t alternate_length = 0;
    uint16_t first_hop_local_address;

    if (!Find_Shortest_Global_Route_Avoiding(source,
                                             destination,
                                             failed_node,
                                             ftp,
                                             alternate_route,
                                             &alternate_length) ||
        alternate_length < 3 ||
        alternate_route[0] != source ||
        alternate_route[alternate_length - 1u] != destination ||
        route_contains(alternate_route, alternate_length, failed_node) ||
        !radio_find_neighbor_local_address(ftp,
                                           alternate_route[1],
                                           &first_hop_local_address))
        return false;

    memset(pending_probes, 0, sizeof(pending_probes));
    active_metrics = metrics;
    active_source = source;
    active_destination = destination;

    return test_node_a_send_probe(metrics,
                                  alternate_route,
                                  alternate_length,
                                  first_hop_local_address,
                                  true,
                                  false,
                                  1,
                                  0,
                                  0,
                                  radio);
}

static void test_node_b_report_run(void)
{
    uint32_t rejected = radio_test_probe_crc_rejections();
    uint32_t observed = (uint32_t)receiver_valid_packets + rejected;

    printf("[TEST RX] CRC-invalid TEST_PROBE frames rejected: %lu "
           "(sender planned %u invalid of %u total)\n",
           (unsigned long)rejected,
           (unsigned)receiver_expected_tampered_packets,
           (unsigned)receiver_expected_packets);
    printf("[TEST RX] Test probes observed: %lu of %u total "
           "(%u valid, %lu invalid CRC)\n",
           (unsigned long)observed,
           (unsigned)receiver_expected_packets,
           (unsigned)receiver_valid_packets,
           (unsigned long)rejected);

    receiver_test_active = false;
}

void test_node_b_service(void)
{
    if (!receiver_test_active)
        return;

    uint64_t now_us = to_us_since_boot(get_absolute_time());
    uint32_t rejected = radio_test_probe_crc_rejections();
    if (rejected != receiver_last_rejection_count)
    {
        receiver_last_rejection_count = rejected;
        receiver_last_activity_us = now_us;
    }

    if ((uint32_t)receiver_valid_packets + rejected >=
            receiver_expected_packets ||
        now_us - receiver_last_activity_us >= TEST_RECEIVER_IDLE_US)
        test_node_b_report_run();
}

bool test_node_b_resolve_reply_hop(ftp_client_t *ftp,
                                   uint32_t next_hop_global_address,
                                   uint16_t *next_hop_local_address)
{
    if (ftp == NULL || next_hop_global_address == 0 ||
        next_hop_local_address == NULL)
        return false;

    uint64_t now_us = to_us_since_boot(get_absolute_time());
    bool cache_fresh =
        reply_hop_cache_valid &&
        reply_hop_cache_global_address == next_hop_global_address &&
        now_us >= reply_hop_cache_updated_at_us &&
        now_us - reply_hop_cache_updated_at_us <= TEST_REPLY_HOP_CACHE_US;

    if (cache_fresh)
    {
        *next_hop_local_address = reply_hop_cache_local_address;
        return true;
    }

    if (!radio_find_neighbor_local_address(ftp,
                                           next_hop_global_address,
                                           next_hop_local_address))
    {
        printf("[TEST RX] Could not look up return hop %08lX\n",
               (unsigned long)next_hop_global_address);
        return false;
    }

    reply_hop_cache_valid = true;
    reply_hop_cache_global_address = next_hop_global_address;
    reply_hop_cache_local_address = *next_hop_local_address;
    reply_hop_cache_updated_at_us =
        to_us_since_boot(get_absolute_time());
    return true;
}

bool test_node_b_handle_probe(uint32_t local_address,
                              uint16_t next_hop_local_address,
                              e32_t *radio,
                              const radio_packet_t *probe)
{
    if (local_address == 0 || radio == NULL || probe == NULL ||
        probe->command != RADIO_CMD_TEST_PROBE ||
        probe->length != TEST_PROBE_PAYLOAD_SIZE ||
        memcmp(probe->data, test_probe_marker, TEST_PROBE_MARKER_SIZE) != 0 ||
        probe->path_length < 2 ||
        probe->path_length > RADIO_MAX_ROUTE_ADDRESSES ||
        probe->path[probe->path_length - 1u] != local_address)
        return false;

    uint8_t expected_packets = probe->data[TEST_PROBE_MARKER_SIZE];
    uint8_t expected_tampered_packets =
        probe->data[TEST_PROBE_MARKER_SIZE + 1u];
    uint8_t probe_index = probe->data[TEST_PROBE_MARKER_SIZE + 2u];
    if (expected_packets == 0 || expected_packets > TEST_MAX_PROBES ||
        expected_tampered_packets >= expected_packets ||
        probe_index >= expected_packets)
        return false;

    if (!receiver_test_active || probe_index == 0)
    {
        if (receiver_test_active)
            test_node_b_report_run();

        radio_test_probe_crc_rejections_reset();
        receiver_test_active = true;
        receiver_expected_packets = expected_packets;
        receiver_expected_tampered_packets = expected_tampered_packets;
        receiver_valid_packets = 0;
        receiver_valid_probe_mask = 0;
        receiver_last_rejection_count = 0;
        receiver_last_activity_us =
            to_us_since_boot(get_absolute_time());
    }
    else if (receiver_expected_packets != expected_packets ||
             receiver_expected_tampered_packets != expected_tampered_packets)
    {
        return false;
    }

    uint16_t probe_mask = (uint16_t)(1u << probe_index);
    if ((receiver_valid_probe_mask & probe_mask) == 0)
    {
        receiver_valid_probe_mask |= probe_mask;
        ++receiver_valid_packets;
    }
    receiver_last_activity_us = to_us_since_boot(get_absolute_time());

    uint32_t reverse_route[RADIO_MAX_ROUTE_ADDRESSES];
    for (uint8_t i = 0; i < probe->path_length; ++i)
        reverse_route[i] = probe->path[probe->path_length - i - 1u];

    radio_packet_t reply;
    bool reply_ready = radio_packet_create(&reply,
                                           local_address,
                                           probe->source,
                                           RADIO_CMD_TEST_REPLY,
                                           0,
                                           probe->sequence) &&
                       radio_packet_set_path(&reply,
                                             reverse_route,
                                             probe->path_length) &&
                       radio_packet_set_data(&reply,
                                             test_probe_marker,
                                             TEST_PROBE_MARKER_SIZE);
    bool sent = false;
    if (reply_ready)
    {
        sleep_ms(TEST_REPLY_DELAY_MS);
        sent = radio_send_packet(radio,
                                 &reply,
                                 next_hop_local_address,
                                 0);
    }

    printf("[TEST RX] Valid probe %u %s\n",
           (unsigned)probe->sequence,
           sent ? "replied" : "reply send failed");
    return sent;
}

bool test_node_a_handle_reply(const radio_packet_t *reply)
{
    if (reply == NULL || active_metrics == NULL ||
        reply->command != RADIO_CMD_TEST_REPLY ||
        reply->source != active_destination ||
        reply->destination != active_source ||
        reply->length != TEST_PROBE_MARKER_SIZE ||
        memcmp(reply->data, test_probe_marker, TEST_PROBE_MARKER_SIZE) != 0)
        return false;

    for (uint8_t i = 0; i < TEST_MAX_PROBES; ++i)
    {
        if (!pending_probes[i].in_use ||
            pending_probes[i].sequence != reply->sequence)
            continue;

        uint64_t received_at_us = to_us_since_boot(get_absolute_time());
        if (received_at_us < pending_probes[i].sent_at_us)
            return false;

        uint64_t round_trip_us =
            received_at_us - pending_probes[i].sent_at_us;
        ++active_metrics->packets_received;
        active_metrics->latency_total_us += round_trip_us / 2u;
        ++active_metrics->latency_samples;
        if (pending_probes[i].recovery_probe)
            (void)test_node_a_record_retransmission(active_metrics,
                                                    received_at_us);
        pending_probes[i].in_use = false;
        if (sequential_run_active)
            sequential_next_send_at_us =
                received_at_us + TEST_INTER_PROBE_GAP_US;
        printf("[TEST TX] Probe %u reply received (RTT %llu us)\n",
               (unsigned)reply->sequence,
               (unsigned long long)round_trip_us);
        return true;
    }

    return false;
}

bool test_node_a_record_failure(test_metrics_t *metrics,
                                uint64_t failure_at_us)
{
    if (metrics == NULL || metrics->failure_recorded)
        return false;

    metrics->failure_at_us = failure_at_us;
    metrics->failure_recorded = true;
    return true;
}

bool test_node_a_record_retransmission(test_metrics_t *metrics,
                                       uint64_t retransmission_at_us)
{
    if (metrics == NULL || !metrics->failure_recorded ||
        metrics->recovery_recorded ||
        retransmission_at_us < metrics->failure_at_us)
        return false;

    metrics->recovery_at_us = retransmission_at_us;
    metrics->recovery_recorded = true;
    return true;
}

double test_metrics_delivery_rate(const test_metrics_t *metrics)
{
    if (metrics == NULL ||
        metrics->probes_attempted <= metrics->tampered_packets_sent)
        return 0.0;

    return (double)metrics->packets_received /
           (double)(metrics->probes_attempted -
                    metrics->tampered_packets_sent);
}

double test_metrics_average_latency_us(const test_metrics_t *metrics)
{
    if (metrics == NULL || metrics->latency_samples == 0)
        return 0.0;

    return (double)metrics->latency_total_us /
           (double)metrics->latency_samples;
}

double test_metrics_protocol_overhead(const test_metrics_t *metrics)
{
    if (metrics == NULL || metrics->total_bytes_sent == 0)
        return 0.0;

    return (double)metrics->protocol_bytes_sent /
           (double)metrics->total_bytes_sent;
}

bool test_metrics_recovery_time_us(const test_metrics_t *metrics,
                                   uint64_t *recovery_time_us)
{
    if (metrics == NULL || recovery_time_us == NULL ||
        !metrics->failure_recorded || !metrics->recovery_recorded)
        return false;

    *recovery_time_us = metrics->recovery_at_us - metrics->failure_at_us;
    return true;
}

void test_metrics_print(const test_metrics_t *metrics)
{
    uint64_t recovery_time_us;

    if (metrics == NULL)
        return;

    uint64_t expected_valid_packets =
        metrics->probes_attempted - metrics->tampered_packets_sent;
    printf("[TEST] Valid-probe delivery success rate: %.2f%% (%llu/%llu; "
           "%llu failed)\n",
           test_metrics_delivery_rate(metrics) * 100.0,
           (unsigned long long)metrics->packets_received,
           (unsigned long long)expected_valid_packets,
           (unsigned long long)metrics->packets_failed);
    printf("[TEST TX] Purposefully invalid-CRC packets sent: %llu of %llu "
           "test packets (%.2f%%)\n",
           (unsigned long long)metrics->tampered_packets_sent,
           (unsigned long long)metrics->probes_attempted,
           metrics->probes_attempted == 0
               ? 0.0
               : 100.0 * (double)metrics->tampered_packets_sent /
                     (double)metrics->probes_attempted);
    printf("[TEST] Estimated one-way latency (half RTT): %.2f us "
           "(%llu samples)\n",
           test_metrics_average_latency_us(metrics),
           (unsigned long long)metrics->latency_samples);
    printf("[TEST] Protocol overhead: %.2f%% (%llu/%llu bytes)\n",
           test_metrics_protocol_overhead(metrics) * 100.0,
           (unsigned long long)metrics->protocol_bytes_sent,
           (unsigned long long)metrics->total_bytes_sent);
    if (test_metrics_recovery_time_us(metrics, &recovery_time_us))
        printf("[TEST] Route recovery time: %llu us\n",
               (unsigned long long)recovery_time_us);
    else
        printf("[TEST] Route recovery time: not measured\n");
}