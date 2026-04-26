"""
eBPF Network Monitor — Real-time threat detection for Sentinel-Stream
Uses BCC to attach eBPF programs to network interfaces for live packet analysis.
"""

import time
import json
import requests
from bcc import BPF
from threading import Thread
import argparse

# ── eBPF Program (C code) ─────────────────────────────────────────────────────
BPF_PROGRAM = """
#include <uapi/linux/ptrace.h>
#include <net/sock.h>
#include <bcc/proto.h>

// Map to store packet counts per IP
BPF_HASH(packet_count, u32, u64);

// Event structure for packet data
struct packet_event {
    u32 src_ip;
    u32 dst_ip;
    u16 src_port;
    u16 dst_port;
    u8 protocol;
    u32 len;
    char payload[64];  // First 64 bytes of payload
};

// Perf buffer for events
BPF_PERF_OUTPUT(events);

// XDP hook for packet capture
int packet_monitor(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if ((void *)eth + sizeof(*eth) > data_end)
        return XDP_PASS;

    struct iphdr *ip = data + sizeof(*eth);
    if ((void *)ip + sizeof(*ip) > data_end)
        return XDP_PASS;

    // Extract basic info
    u32 src_ip = ip->saddr;
    u32 dst_ip = ip->daddr;
    u8 protocol = ip->protocol;

    // TCP/UDP ports
    u16 src_port = 0, dst_port = 0;
    if (protocol == IPPROTO_TCP || protocol == IPPROTO_UDP) {
        struct tcphdr *tcp = (void *)ip + sizeof(*ip);
        if ((void *)tcp + sizeof(*tcp) <= data_end) {
            src_port = tcp->source;
            dst_port = tcp->dest;
        }
    }

    // Increment packet count
    u64 *count = packet_count.lookup(&src_ip);
    if (count) {
        (*count)++;
    } else {
        u64 init_count = 1;
        packet_count.update(&src_ip, &init_count);
    }

    // Send event for analysis (sample every 100 packets to avoid overload)
    static u64 sample_counter = 0;
    sample_counter++;
    if (sample_counter % 100 == 0) {
        struct packet_event event = {};
        event.src_ip = src_ip;
        event.dst_ip = dst_ip;
        event.src_port = ntohs(src_port);
        event.dst_port = ntohs(dst_port);
        event.protocol = protocol;
        event.len = ip->tot_len;

        // Copy payload (up to 64 bytes)
        void *payload_start = (void *)ip + (ip->ihl * 4);
        u32 payload_len = data_end - payload_start;
        if (payload_len > 64) payload_len = 64;
        if (payload_start + payload_len <= data_end) {
            bpf_probe_read_kernel(event.payload, payload_len, payload_start);
        }

        events.perf_submit(ctx, &event, sizeof(event));
    }

    return XDP_PASS;  // Allow packet to continue
}
"""

class EBPFMonitor:
    def __init__(self, interface="eth0", api_url="http://localhost:8000"):
        self.interface = interface
        self.api_url = api_url
        self.bpf = None
        self.running = False

    def start(self):
        print(f"Starting eBPF monitor on interface {self.interface}")
        self.bpf = BPF(text=BPF_PROGRAM)

        # Attach XDP program
        self.bpf.attach_xdp(dev=self.interface, fn_name="packet_monitor")

        # Setup perf buffer
        def handle_event(cpu, data, size):
            event = self.bpf["events"].event(data)
            self._process_packet(event)

        self.bpf["events"].open_perf_buffer(handle_event)

        self.running = True
        while self.running:
            try:
                self.bpf.perf_buffer_poll(timeout=1000)
            except KeyboardInterrupt:
                break

    def stop(self):
        self.running = False
        if self.bpf:
            self.bpf.remove_xdp(dev=self.interface)

    def _process_packet(self, event):
        # Convert IPs to string
        src_ip = ".".join(str((event.src_ip >> (i*8)) & 0xFF) for i in range(3, -1, -1))
        dst_ip = ".".join(str((event.dst_ip >> (i*8)) & 0xFF) for i in range(3, -1, -1))

        # Extract payload as string (basic, for demo)
        payload = ""
        try:
            payload = bytes(event.payload).decode('utf-8', errors='ignore').strip('\x00')
        except:
            pass

        # Create log entry
        log_entry = {
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "port": event.dst_port,
            "protocol": "TCP" if event.protocol == 6 else "UDP" if event.protocol == 17 else "OTHER",
            "payload": payload[:100] if payload else None,  # Limit payload
            "bytes_transferred": event.len
        }

        # Send to API
        try:
            response = requests.post(f"{self.api_url}/scan",
                                   json={"logs": [log_entry]},
                                   timeout=5)
            if response.status_code == 200:
                result = response.json()
                threats = result.get("threats_detected", 0)
                if threats > 0:
                    print(f"Threat detected: {threats} threats in packet from {src_ip}")
            else:
                print(f"API error: {response.status_code}")
        except Exception as e:
            print(f"Failed to send to API: {e}")

def main():
    parser = argparse.ArgumentParser(description="eBPF Network Monitor for Sentinel-Stream")
    parser.add_argument("--interface", default="eth0", help="Network interface to monitor")
    parser.add_argument("--api-url", default="http://localhost:8000", help="Sentinel-Stream API URL")
    args = parser.parse_args()

    monitor = EBPFMonitor(interface=args.interface, api_url=args.api_url)

    try:
        monitor.start()
    except KeyboardInterrupt:
        print("Stopping monitor...")
        monitor.stop()

if __name__ == "__main__":
    main()</content>
<parameter name="filePath">/home/siddharth/network_sentinel/sentinel_stream/app/ebpf_monitor.py