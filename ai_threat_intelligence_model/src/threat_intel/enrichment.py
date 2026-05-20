from __future__ import annotations

from typing import Any, Dict, List, Optional

from .schema import EnrichmentContext

WELL_KNOWN_PORTS: Dict[int, str] = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}

SUSPICIOUS_PORTS: Dict[int, str] = {
    4444: "Metasploit default listener",
    5555: "Android debug bridge",
    6666: "IRC back-door",
    6667: "IRC",
    8888: "Alternative HTTP / backdoor",
    12345: "NetBus trojan",
    31337: "Back Orifice / elite",
    1337: "Common hacker-culture port",
}

PROTOCOL_NAMES: Dict[int, str] = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
}


def _get_col(record: Dict[str, Any], *candidates: str) -> Any:
    for name in candidates:
        if name in record:
            return record[name]
        low = name.lower()
        for k, v in record.items():
            if k.lower().strip() == low:
                return v
    return None


def _safe_float(val: Any) -> Optional[float]:
    if val is None:
        return None
    try:
        return float(val)
    except (ValueError, TypeError):
        return None


class ThreatEnricher:

    def enrich(self, record: Dict[str, Any]) -> EnrichmentContext:
        ctx = EnrichmentContext()
        self._enrich_port(record, ctx)
        self._enrich_protocol(record, ctx)
        self._enrich_flow_stats(record, ctx)
        return ctx

    @staticmethod
    def _enrich_port(record: Dict[str, Any], ctx: EnrichmentContext) -> None:
        raw = _get_col(record, "Dst Port", "dst_port", "Destination Port", "dport")
        if raw is None:
            return
        try:
            port = int(float(raw))
        except (ValueError, TypeError):
            return

        if port in SUSPICIOUS_PORTS:
            ctx.port_info = f"Suspicious port {port} ({SUSPICIOUS_PORTS[port]})"
            ctx.threat_indicators.append(f"Connection to suspicious port {port}")
        elif port in WELL_KNOWN_PORTS:
            ctx.port_info = f"{WELL_KNOWN_PORTS[port]} (port {port})"
        elif port > 49152:
            ctx.port_info = f"Ephemeral port {port}"
        else:
            ctx.port_info = f"Port {port}"

    @staticmethod
    def _enrich_protocol(record: Dict[str, Any], ctx: EnrichmentContext) -> None:
        raw = _get_col(record, "Protocol", "proto", "Protocol Type")
        if raw is None:
            return
        text = str(raw).strip()
        try:
            ctx.protocol_info = PROTOCOL_NAMES.get(int(float(text)), f"Protocol {text}")
        except (ValueError, TypeError):
            ctx.protocol_info = text.upper()

    @staticmethod
    def _enrich_flow_stats(record: Dict[str, Any], ctx: EnrichmentContext) -> None:
        fwd_pkts = _safe_float(
            _get_col(record, "Total Fwd Packet", "Total Fwd Packets", "spkts")
        )
        bwd_pkts = _safe_float(
            _get_col(record, "Total Bwd packets", "Total Backward Packets", "dpkts")
        )
        total_pkts = (fwd_pkts or 0) + (bwd_pkts or 0)

        if total_pkts > 10_000:
            ctx.flow_anomalies.append(f"Very high packet count ({total_pkts:,.0f})")
        elif total_pkts > 1_000:
            ctx.flow_anomalies.append(f"High packet count ({total_pkts:,.0f})")

        duration = _safe_float(_get_col(record, "Flow Duration", "dur", "duration"))
        if duration is not None:
            if duration > 3_600_000_000:
                ctx.flow_anomalies.append(f"Very long flow ({duration / 1e6:.0f}s)")
            elif duration > 600_000_000:
                ctx.flow_anomalies.append(f"Long flow ({duration / 1e6:.0f}s)")
            elif duration == 0 and total_pkts > 100:
                ctx.flow_anomalies.append(
                    "Zero-duration flow with many packets (possible scan)"
                )

        fwd_bytes = _safe_float(
            _get_col(record, "Total Length of Fwd Packet", "sbytes", "TotLen Fwd Pkts")
        )
        bwd_bytes = _safe_float(
            _get_col(record, "Total Length of Bwd Packet", "dbytes", "TotLen Bwd Pkts")
        )
        total_bytes = (fwd_bytes or 0) + (bwd_bytes or 0)
        if total_bytes > 10_000_000:
            ctx.flow_anomalies.append(
                f"Large data transfer ({total_bytes / 1e6:.1f} MB)"
            )

        if fwd_pkts and bwd_pkts and fwd_pkts > 0 and bwd_pkts > 0:
            ratio = fwd_pkts / bwd_pkts
            if ratio > 100:
                ctx.flow_anomalies.append("Heavily asymmetric flow (mostly outbound)")
            elif ratio < 0.01:
                ctx.flow_anomalies.append("Heavily asymmetric flow (mostly inbound)")

        syn = _safe_float(_get_col(record, "SYN Flag Count", "SYN Flag Cnt"))
        if syn and syn > 100:
            ctx.flow_anomalies.append(
                f"High SYN flag count ({syn:.0f}) — possible SYN scan/flood"
            )

        psh = _safe_float(
            _get_col(record, "PSH Flag Count", "PSH Flag Cnt", "Fwd PSH Flags")
        )
        if psh and psh > 100:
            ctx.flow_anomalies.append(f"High PSH flag count ({psh:.0f})")
