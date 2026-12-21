mod alloc_tracker;
mod constants;
mod suite_a_quic;
mod suite_b_sigverify;
mod suite_c_pipeline;
mod suite_d_firedancer;
mod tx_format;

use alloc_tracker::TrackingAllocator;
use serde::Serialize;
use std::fs::File;
use std::io::Write;
use std::process::Command;

#[global_allocator]
static GLOBAL: TrackingAllocator = TrackingAllocator;

#[derive(Debug, Serialize)]
struct RunMetadata {
    timestamp_local: String,
    command: String,
    rustc_version: String,
    cpu_model: String,
    cpu_cores: usize,
    slot_duration_ms: u64,
    crates: serde_json::Value,
}

#[derive(Debug, Serialize)]
struct FullReport {
    metadata: RunMetadata,
    suite_a_quic: Vec<suite_a_quic::SuiteAQuicResult>,
    suite_a_dos: Vec<suite_a_quic::SuiteADosResult>,
    suite_b_sigverify: Vec<suite_b_sigverify::SuiteBResult>,
    suite_c_schemes: Vec<suite_c_pipeline::SchemeMicrobench>,
    suite_c_mixes: Vec<suite_c_pipeline::SuiteCMixResult>,
    suite_d_firedancer: Vec<suite_d_firedancer::SuiteDResult>,
}

fn cmd_out(bin: &str, args: &[&str]) -> String {
    Command::new(bin)
        .args(args)
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

#[tokio::main]
async fn main() {
    let timestamp_local = cmd_out("date", &["+%Y-%m-%d %H:%M:%S %Z (UTC%z)"]);
    let rustc_version = cmd_out("rustc", &["--version"]);
    let cpu_model = cmd_out(
        "sh",
        &["-c", r#"lscpu | awk -F: '/Model name/{gsub(/^ +/, "", $2); print $2; exit}'"#],
    );
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);

    println!("=== Solana PQ TPU / QUIC / SigVerify Benchmark ===");
    println!("Time:  {}", timestamp_local);
    println!("Rust:  {}", rustc_version);
    println!("CPU:   {} ({} cores)", cpu_model, cpu_cores);
    println!("Slot:  {} ms (5 slots/sec)", constants::SLOT_DURATION_MS);

    println!("
[1/4] Running Suite A: Real quinn loopback QUIC + PacketAccumulator...");
    let (suite_a_quic, suite_a_dos) = suite_a_quic::run_suite_a().await;
    for r in &suite_a_quic {
        println!(
            "  {:40} | {:7.0} tx/s | {:6.1} MB/s | chunks={:4.1} | coal={:5.1}% | ret={:6.0} B",
            r.label, r.tx_per_sec, r.throughput_mb_s, r.avg_chunks_per_tx, r.coalesced_pct, r.avg_retained_bytes_per_tx
        );
    }
    for d in &suite_a_dos {
        println!(
            "  {:40} | payload={:6} B | retained={:9} B | peak_heap={:9} B | amp={:6.1}x | coal={:5.1}%",
            d.label, d.total_payload_bytes, d.total_retained_capacity_bytes, d.heap_peak_delta_bytes, d.memory_amplification_x, d.coalesced_pct
        );
    }

    println!("
[2/4] Running Suite B: PR #105 parse-first vs version-first early reject...");
    let suite_b_sigverify = suite_b_sigverify::run_suite_b();
    for r in &suite_b_sigverify {
        println!(
            "  {:28} ({}t) | parse-first {:6.1} ns ({:5.2} Mpps) vs ver-first {:5.1} ns ({:6.2} Mpps) | {:5.1}x",
            r.scenario, r.threads, r.parse_first_p50_ns, r.parse_first_mpps, r.version_first_p50_ns, r.version_first_mpps, r.speedup_x
        );
    }

    println!("
[3/4] Running Suite C: Mixed PQ end-to-end SigVerify + 200 ms slot shred packer...");
    let (suite_c_schemes, suite_c_mixes) = suite_c_pipeline::run_suite_c();
    for s in &suite_c_schemes {
        println!(
            "  {:20} | 1t: {:8.2} us ({:8.0} sig/s) | 8t: {:8.2} us/sig ({:9.0} sig/s)",
            s.scheme, s.verify_1t_us, s.verify_1t_sigs_per_sec, s.verify_8t_us_per_sig, s.verify_8t_sigs_per_sec
        );
    }
    for m in &suite_c_mixes {
        println!(
            "  {:18} PQ={:3}% | avg={:6.0} B | 8t={:7.0} tx/s ({:6.1} MB/s) | eff={:7.0} tx/s | shreds={:5.1}% | turbine={:6.0} Mbps | {}",
            m.cap_profile, m.pq_share_pct, m.avg_tx_bytes, m.verify_8t_tx_per_sec, m.verify_8t_mb_per_sec, m.effective_tps, m.shred_cap_utilization_pct, m.turbine_raw_wire_mbps, m.bottleneck
        );
    }

    println!("
[4/4] Running Suite D: Firedancer fixed-MTU tile ring footprint & cache microbench...");
    let suite_d_firedancer = suite_d_firedancer::run_suite_d();
    for d in &suite_d_firedancer {
        println!(
            "  {:22} | stride={:5} B | total={:6.1} MB | vd3x={:4.1} MB | vd_rand_1t={:5.1} ns | dr_rand_1t={:5.1} ns | dr_8t={:5.1} Mslots/s",
            d.mtu_label, d.parsed_mtu_stride_bytes, d.total_tpu_workspace_mb, d.verify_dedup_3x_mb, d.verify_dedup_rand_ns_per_slot_1t, d.dedup_resolv_rand_ns_per_slot_1t, d.dedup_resolv_rand_mslots_per_sec_8t
        );
    }

    let report = FullReport {
        metadata: RunMetadata {
            timestamp_local,
            command: "cargo run --release".to_string(),
            rustc_version,
            cpu_model,
            cpu_cores,
            slot_duration_ms: constants::SLOT_DURATION_MS,
            crates: serde_json::json!({
                "quinn": "0.11.12",
                "ed25519-dalek": "2.2.0",
                "fips204": "0.4.6",
                "pqcrypto-falcon": "0.4.1",
                "fips205": "0.4.1",
                "rayon": "1.12.0",
                "smallvec": "1.15.1",
                "bytes": "1.11"
            }),
        },
        suite_a_quic,
        suite_a_dos,
        suite_b_sigverify,
        suite_c_schemes,
        suite_c_mixes,
        suite_d_firedancer,
    };

    // Write results.json
    let json = serde_json::to_string_pretty(&report).expect("serialize json");
    let mut jf = File::create("results.json").expect("create results.json");
    jf.write_all(json.as_bytes()).expect("write results.json");

    // Write results.csv (flat summary of all 4 suites)
    let mut cf = File::create("results.csv").expect("create results.csv");
    writeln!(cf, "suite,label,metric_1_name,metric_1_val,metric_2_name,metric_2_val,metric_3_name,metric_3_val,metric_4_name,metric_4_val").unwrap();
    for r in &report.suite_a_quic {
        writeln!(
            cf,
            "suite_a_quic,{},tx_per_sec,{:.2},throughput_mb_s,{:.2},avg_chunks,{:.2},coalesced_pct,{:.2}",
            r.label, r.tx_per_sec, r.throughput_mb_s, r.avg_chunks_per_tx, r.coalesced_pct
        ).unwrap();
    }
    for d in &report.suite_a_dos {
        writeln!(
            cf,
            "suite_a_dos,{},payload_bytes,{},retained_bytes,{},peak_heap_bytes,{},amplification_x,{:.2}",
            d.label, d.total_payload_bytes, d.total_retained_capacity_bytes, d.heap_peak_delta_bytes, d.memory_amplification_x
        ).unwrap();
    }
    for r in &report.suite_b_sigverify {
        writeln!(
            cf,
            "suite_b_sigverify,{}_{}t,parse_first_p50_ns,{:.2},version_first_p50_ns,{:.2},version_first_mpps,{:.2},speedup_x,{:.2}",
            r.scenario, r.threads, r.parse_first_p50_ns, r.version_first_p50_ns, r.version_first_mpps, r.speedup_x
        ).unwrap();
    }
    for s in &report.suite_c_schemes {
        writeln!(
            cf,
            "suite_c_scheme,{},verify_1t_us,{:.2},verify_1t_sigs_s,{:.2},verify_8t_us,{:.2},verify_8t_sigs_s,{:.2}",
            s.scheme, s.verify_1t_us, s.verify_1t_sigs_per_sec, s.verify_8t_us_per_sig, s.verify_8t_sigs_per_sec
        ).unwrap();
    }
    for m in &report.suite_c_mixes {
        writeln!(
            cf,
            "suite_c_mix,{}_pq{}pct,verify_8t_tps,{:.2},effective_tps,{:.2},shred_util_pct,{:.2},turbine_mbps,{:.2}",
            m.cap_profile.replace(',', ""), m.pq_share_pct, m.verify_8t_tx_per_sec, m.effective_tps, m.shred_cap_utilization_pct, m.turbine_raw_wire_mbps
        ).unwrap();
    }
    for d in &report.suite_d_firedancer {
        writeln!(
            cf,
            "suite_d_firedancer,{},total_workspace_mb,{:.2},verify_dedup_3x_mb,{:.2},dedup_resolv_rand_1t_ns,{:.2},dedup_resolv_8t_mslots_s,{:.2}",
            d.mtu_label.replace(',', ""), d.total_tpu_workspace_mb, d.verify_dedup_3x_mb, d.dedup_resolv_rand_ns_per_slot_1t, d.dedup_resolv_rand_mslots_per_sec_8t
        ).unwrap();
    }

    println!("
Wrote results.json and results.csv");
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use suite_a_quic::PacketAccumulator;
    use tx_format::{
        build_invalid_version_tx, build_valid_tx, verify_gate_parse_first,
        verify_gate_version_first, SizeCapProfile, TxVersion,
    };

    #[test]
    fn test_packet_accumulator_coalescing_boundary() {
        let mut acc8 = PacketAccumulator::<8>::new();
        for _ in 0..8 {
            assert!(acc8.push(Bytes::from_static(b"a"), 12_288));
        }
        assert!(acc8.coalesced.is_none());
        // 9th chunk triggers coalescing to full 12,288 B capacity
        assert!(acc8.push(Bytes::from_static(b"b"), 12_288));
        assert!(acc8.coalesced.is_some());
        let (buf, was_coal, cap) = acc8.finish();
        assert!(was_coal);
        assert_eq!(buf.len(), 9);
        assert_eq!(cap, 12_288);
    }

    #[test]
    fn test_packet_accumulator_enforces_max_size() {
        let mut acc = PacketAccumulator::<8>::new();
        assert!(acc.push(Bytes::from(vec![1u8; 4096]), 8192));
        assert!(acc.push(Bytes::from(vec![2u8; 4096]), 8192));
        assert!(!acc.push(Bytes::from_static(b"x"), 8192));
    }

    #[test]
    fn test_parse_first_and_version_first_agree() {
        let valid_legacy = build_valid_tx(TxVersion::Legacy, 250, 4, 1);
        assert!(verify_gate_parse_first(&valid_legacy, SizeCapProfile::Cap8KiB).is_some());
        assert!(verify_gate_version_first(&valid_legacy, SizeCapProfile::Cap8KiB).is_some());

        let oversized_legacy = build_valid_tx(TxVersion::Legacy, 2_048, 12, 2);
        assert!(verify_gate_parse_first(&oversized_legacy, SizeCapProfile::Cap8KiB).is_none());
        assert!(verify_gate_version_first(&oversized_legacy, SizeCapProfile::Cap8KiB).is_none());

        let valid_v1_8k = build_valid_tx(TxVersion::V1, 8_192, 16, 3);
        assert!(verify_gate_parse_first(&valid_v1_8k, SizeCapProfile::Cap4KiB).is_none());
        assert!(verify_gate_version_first(&valid_v1_8k, SizeCapProfile::Cap4KiB).is_none());
        assert!(verify_gate_parse_first(&valid_v1_8k, SizeCapProfile::Cap8KiB).is_some());
        assert!(verify_gate_version_first(&valid_v1_8k, SizeCapProfile::Cap8KiB).is_some());

        let bad_ver = build_invalid_version_tx(8_192, 0x85, 4);
        assert!(verify_gate_parse_first(&bad_ver, SizeCapProfile::Cap12KiB).is_none());
        assert!(verify_gate_version_first(&bad_ver, SizeCapProfile::Cap12KiB).is_none());
    }

    #[test]
    fn test_200ms_slot_shred_math() {
        assert_eq!(constants::SLOT_DURATION_MS, 200);
        assert_eq!(constants::SLOTS_PER_SECOND, 5.0);
        assert_eq!(constants::MAX_DATA_BYTES_PER_SLOT, 32_768 * 963);
        assert_eq!(constants::MAX_DATA_BYTES_PER_SLOT, 31_555_584);
    }
}
