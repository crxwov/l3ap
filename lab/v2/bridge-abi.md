# Native bridge ABI

The checked bridge ABI changes six native symbols. Direct callers must update
both the function name and argument list; the old lengthless symbols are not
exported. This avoids silently loading an incompatible native signature.
`transport/l3ap_bridge.py` preserves the previous Python call signatures for
Python-owned buffers and passes their actual available capacity to the new ABI.

| Native export | Additional arguments |
| --- | --- |
| `l3ap2_session_init_auth_v2` | Size immediately after each fixed-size input buffer; returns 1 on success, 0 on invalid input. |
| `l3ap2_gate_create_v2` | Size immediately after the fixed-size input buffer. |
| `l3ap2_issue_cookie_v2` | Size immediately after each fixed-size input buffer; the output already has a byte capacity. |
| `l3ap2_gate_inspect_v2` | Byte capacity immediately after the optional session ID output. |
| `l3ap2_send_ip_v2` | Number of `Frame` slots after the output pointer; at least two slots are required. |
| `l3ap2_tun_open_v2` | Byte capacity after the optional interface-name output; at least 16 bytes are required when provided. |

Sizes are measured in bytes except for the `Frame` count. The caller must still
provide valid storage for the declared capacity. Invalid capacities are rejected
before output writes; gate inspection also rejects them before consuming the
request. Fixed-size inputs require their exact sizes: 32, 16, and 8 bytes
respectively. Raw pointers with unknown capacity must use the explicit v2 API
rather than the Python compatibility wrappers. The complete native signatures
are declared in [`lab_bridge.cpp`](../../lab_bridge.cpp). As with the native
API, callers supplying ctypes objects backed by external memory remain
responsible for that memory being valid and writable for the declared extent.

`lab/v2/test_lab_bridge_abi.py` exercises short buffers and Python compatibility
without networking. It is also included in the existing CI E2E test invocation.
