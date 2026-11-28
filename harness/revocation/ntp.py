"""Measure the laptop clock's offset against Amazon Time Sync (time.aws.com).

Lambda probes timestamp with Amazon Time Sync; the revocation timestamp (t0) is
taken on the laptop. Correcting t0 by this offset puts both on the same clock.
"""
import socket
import struct
import time

NTP_EPOCH_DELTA = 2208988800  # 1900-01-01 -> 1970-01-01


def _ntp_ts(b):
    sec, frac = struct.unpack("!II", b)
    return sec - NTP_EPOCH_DELTA + frac / 2**32


def ntp_offset(server="time.aws.com", samples=6, timeout=2.0):
    """Return (offset_seconds, round_trip_delay) from the lowest-delay sample.

    true_time = local_time + offset
    """
    best = None
    for _ in range(samples):
        packet = b"\x23" + 47 * b"\0"  # LI=0, VN=4, Mode=3 (client)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            t1 = time.time()
            s.sendto(packet, (server, 123))
            data, _ = s.recvfrom(48)
            t4 = time.time()
        t2, t3 = _ntp_ts(data[32:40]), _ntp_ts(data[40:48])
        offset = ((t2 - t1) + (t3 - t4)) / 2
        delay = (t4 - t1) - (t3 - t2)
        if best is None or delay < best[1]:
            best = (offset, delay)
        time.sleep(0.2)
    return best
