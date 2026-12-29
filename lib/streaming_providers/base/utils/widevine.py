"""Widevine helpers."""


def _fields(buf: bytes) -> dict:
    """Top-level protobuf fields {number: value}; ValueError if malformed."""
    out, i = {}, 0
    def varint():
        nonlocal i
        result = shift = 0
        while i < len(buf) and shift < 64:
            byte = buf[i]
            i += 1
            result |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return result
            shift += 7
        raise ValueError("bad varint")
    while i < len(buf):
        tag = varint()
        number, wire = tag >> 3, tag & 7
        if wire == 0:
            out[number] = varint()
        elif wire == 2:
            length = varint()
            if i + length > len(buf):
                raise ValueError("truncated field")
            out[number] = buf[i:i + length]
            i += length
        else:
            raise ValueError("unexpected wire type")
    return out


def is_widevine_service_certificate(data: bytes) -> bool:
    """Structural check only; the CDM verifies the signature."""
    try:
        msg = _fields(data)
        if msg.get(1) == 5:               # SignedMessage, SERVICE_CERTIFICATE
            msg = _fields(msg[2])         # SignedDrmCertificate
        cert, signature = msg[1], msg[2]
        return bool(signature) and _fields(cert).get(1) == 3  # SERVICE
    except (ValueError, KeyError, TypeError):
        return False
