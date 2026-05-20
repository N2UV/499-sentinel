from __future__ import annotations

from typing import Iterable, List

_MEANINGS = {
    "rate": "traffic rate",
    "iat": "packet timing (inter-arrival time)",
    "flow iat": "flow timing",
    "flow iat mean": "flow timing (average)",
    "flow iat std": "flow timing variability",
    "flow iat max": "flow timing (largest gap)",
    "flow iat min": "flow timing (smallest gap)",
    "fwd iat": "forward packet timing",
    "bwd iat": "reverse packet timing",
    "active mean": "active-period length",
    "idle mean": "idle-period length",
    "flow duration": "flow duration",
    "duration": "flow duration",
    "total fwd packet": "forward packet count",
    "total fwd packets": "forward packet count",
    "total bwd packets": "reverse packet count",
    "total backward packets": "reverse packet count",
    "fwd packet count": "forward packet count",
    "bwd packet count": "reverse packet count",
    "subflow fwd packets": "forward subflow packets",
    "subflow bwd packets": "reverse subflow packets",
    "packet length mean": "average packet size",
    "packet length std": "packet size variability",
    "packet length max": "largest packet size",
    "packet length min": "smallest packet size",
    "average packet size": "average packet size",
    "avg packet size": "average packet size",
    "fwd packet length mean": "average forward packet size",
    "fwd packet length std": "forward packet size variability",
    "fwd packet length max": "largest forward packet size",
    "fwd packet length min": "smallest forward packet size",
    "fwd segment size avg": "forward segment size",
    "bwd packet length mean": "average reverse packet size",
    "bwd segment size avg": "reverse segment size",
    "total length of fwd packet": "total forward bytes",
    "total length of fwd packets": "total forward bytes",
    "total length of bwd packet": "total reverse bytes",
    "total length of bwd packets": "total reverse bytes",
    "protocol": "network protocol",
    "proto": "network protocol",
    "dst port": "destination port",
    "destination port": "destination port",
    "src port": "source port",
    "source port": "source port",
    "syn flag count": "SYN flag activity",
    "ack flag count": "ACK flag activity",
    "fin flag count": "FIN flag activity",
    "rst flag count": "RST flag activity",
    "psh flag count": "PSH flag activity",
    "urg flag count": "URG flag activity",
    "fwd header length": "forward header length",
    "bwd header length": "reverse header length",
    "init win bytes forward": "initial TCP window (forward)",
    "init win bytes backward": "initial TCP window (reverse)",
    "init_win_bytes_forward": "initial TCP window (forward)",
    "init_win_bytes_backward": "initial TCP window (reverse)",
    "flow bytes/s": "bytes per second",
    "flow packets/s": "packets per second",
}


def _strip_transformer_prefix(name: str) -> str:

    if "__" in name:
        return name.split("__", 1)[1]
    return name


def humanize(name: str) -> str:
    clean = _strip_transformer_prefix(str(name)).strip().lower()
    if clean in _MEANINGS:
        return _MEANINGS[clean]

    for key, phrase in _MEANINGS.items():
        if key in clean:
            return phrase
    return clean


def humanize_list(
    names: Iterable[str],
    *,
    max_items: int = 3,
    drop_unknown: bool = True,
) -> List[str]:
    out: List[str] = []
    seen: set[str] = set()
    for raw in names:
        clean = _strip_transformer_prefix(str(raw)).strip().lower()
        phrase = _MEANINGS.get(clean)
        if phrase is None:
            hit = None
            for key, candidate in _MEANINGS.items():
                if key in clean:
                    hit = candidate
                    break
            phrase = hit
        if phrase is None:
            if drop_unknown:
                continue
            phrase = clean
        if phrase in seen:
            continue
        seen.add(phrase)
        out.append(phrase)
        if len(out) >= max_items:
            break
    return out
