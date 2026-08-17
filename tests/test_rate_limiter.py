"""
SentinelWall - Rate Limiter & Port Scan Detector Tests
Run with: python3 -m pytest tests/test_rate_limiter.py -v
"""
import os
import sys
import time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.rate_limiter import RateLimiter, TokenBucket
from core.port_scan_detector import PortScanDetector


def test_token_bucket_allows_up_to_capacity():
    bucket = TokenBucket(capacity=5, refill_rate=0)  # no refill during test
    for _ in range(5):
        assert bucket.consume(1) is True
    assert bucket.consume(1) is False


def test_rate_limiter_blocks_after_threshold():
    rl = RateLimiter(max_connections_per_window=3, window_seconds=10, syn_flood_threshold=100)
    ip = "10.0.0.5"
    results = [rl.allow_connection(ip) for _ in range(5)]
    assert results[:3] == [True, True, True]
    assert results[3:] == [False, False]


def test_rate_limiter_tracks_ips_independently():
    rl = RateLimiter(max_connections_per_window=2, window_seconds=10, syn_flood_threshold=100)
    assert rl.allow_connection("10.0.0.1") is True
    assert rl.allow_connection("10.0.0.1") is True
    assert rl.allow_connection("10.0.0.1") is False
    # A different IP should have its own independent bucket
    assert rl.allow_connection("10.0.0.2") is True


def test_syn_flood_detection_triggers_above_threshold():
    rl = RateLimiter(max_connections_per_window=1000, window_seconds=10, syn_flood_threshold=5)
    ip = "10.0.0.9"
    flagged = [rl.record_syn(ip) for _ in range(10)]
    # Should not flag until we exceed the threshold of 5 SYNs within 1s
    assert flagged[:5] == [False] * 5
    assert any(flagged[5:])


def test_port_scan_detector_flags_after_threshold_distinct_ports():
    detector = PortScanDetector(distinct_ports_threshold=5, window_seconds=10)
    ip = "10.0.0.7"
    results = [detector.record_and_check(ip, port) for port in range(1, 10)]
    assert results[:5] == [False] * 5
    assert any(results[5:])


def test_port_scan_detector_ignores_repeated_same_port():
    detector = PortScanDetector(distinct_ports_threshold=3, window_seconds=10)
    ip = "10.0.0.8"
    # Hitting the SAME port repeatedly should never trigger port-scan detection
    results = [detector.record_and_check(ip, 80) for _ in range(20)]
    assert all(r is False for r in results)
