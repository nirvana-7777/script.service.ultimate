# resources/lib/providers/joyn/protobuf.py
def _read_varint(buf: bytes, i: int):
    shift = result = 0
    while True:
        b = buf[i]; i += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, i
        shift += 7

def extract_pb_field(buf: bytes, field_no: int) -> bytes:
    i = 0
    while i < len(buf):
        tag, i = _read_varint(buf, i)
        fno, wt = tag >> 3, tag & 7
        if wt == 2:
            ln, i = _read_varint(buf, i)
            val = buf[i:i+ln]; i += ln
            if fno == field_no:
                return val
        elif wt == 0:
            _, i = _read_varint(buf, i)
        elif wt == 5:
            i += 4
        elif wt == 1:
            i += 8
        else:
            raise ValueError(f"unsupported wire type {wt}")
    raise KeyError(f"field {field_no} not found")