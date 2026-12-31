"""Local C ABI buffer-contract regression tests; no network access required."""

import ctypes as c
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "transport"))

from l3ap_bridge import Frame, NONCE_LEN, PSK_LEN, SID_LEN, bind

LIB_PATH = os.environ.get("L3AP_LIB", r"E:\projects\_scratch\l3ap-v2-build\lab_bridge.dll")


class LabBridgeAbiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lib = bind(LIB_PATH)

    def setUp(self):
        self.key = bytes(range(PSK_LEN))
        self.sid = bytes(range(SID_LEN))
        self.nonce = bytes(range(NONCE_LEN))
        self.session = self.lib.l3ap2_session_create()
        self.assertTrue(self.session)
        self.addCleanup(self.lib.l3ap2_session_close, self.session)

    def test_auth_inputs_require_full_buffer_lengths(self):
        init = self.lib.l3ap2_session_init_auth_v2
        self.assertEqual(init(self.session, self.key[:-1], PSK_LEN - 1, self.sid, SID_LEN, 0), 0)
        self.assertEqual(init(self.session, self.key, PSK_LEN, self.sid[:-1], SID_LEN - 1, 0), 0)
        self.assertEqual(self.lib.l3ap2_register_lane(self.session, 0, 0, 1, 0), 0)
        self.assertEqual(init(self.session, self.key, PSK_LEN, self.sid, SID_LEN, 0), 1)
        self.assertEqual(self.lib.l3ap2_register_lane(self.session, 0, 0, 1, 0), 1)

    def test_send_ip_requires_two_frame_slots_before_writing(self):
        self.lib.l3ap2_session_init_auth(self.session, self.key, self.sid, 0)
        self.assertEqual(self.lib.l3ap2_register_lane(self.session, 0, 0, 1, 0), 1)
        packet = bytes([0x45]) + bytes(47)
        small = (Frame * 1)()
        c.memset(c.byref(small), 0x5A, c.sizeof(small))
        before = bytes(small)
        self.assertEqual(self.lib.l3ap2_send_ip_v2(self.session, packet, len(packet), 0, c.byref(small), 1), 0)
        self.assertEqual(bytes(small), before)
        full = (Frame * 2)()
        self.assertEqual(self.lib.l3ap2_send_ip(self.session, packet, len(packet), 0, c.byref(full)), 1)
        self.assertEqual(full[0].size, len(packet) + 1)

    def test_gate_and_cookie_buffers_are_checked_before_use(self):
        create = self.lib.l3ap2_gate_create_v2
        self.assertFalse(create(self.key[:-1], PSK_LEN - 1, b"/test"))
        gate = create(self.key, PSK_LEN, b"/test")
        self.assertTrue(gate)
        self.addCleanup(self.lib.l3ap2_gate_close, gate)
        output = c.create_string_buffer(80)
        issue = self.lib.l3ap2_issue_cookie_v2
        for key_len, sid_len, nonce_len, out_len in (
            (PSK_LEN - 1, SID_LEN, NONCE_LEN, 80),
            (PSK_LEN, SID_LEN - 1, NONCE_LEN, 80),
            (PSK_LEN, SID_LEN, NONCE_LEN - 1, 80),
            (PSK_LEN, SID_LEN, NONCE_LEN, 1),
        ):
            trial_output = c.create_string_buffer(out_len)
            c.memset(trial_output, 0x5A, c.sizeof(trial_output))
            self.assertEqual(issue(self.key[:key_len], key_len, self.sid[:sid_len], sid_len, 0, 1, 1000,
                                   self.nonce[:nonce_len], nonce_len, trial_output, out_len), 0)
            self.assertEqual(trial_output.raw, bytes([0x5A]) * len(trial_output))
        self.assertGreater(issue(self.key, PSK_LEN, self.sid, SID_LEN, 0, 1, 1000,
                                 self.nonce, NONCE_LEN, output, len(output)), 0)
        cookie = b"__Host-sid=" + output.value
        short_sid = (c.c_uint8 * (SID_LEN - 1))()
        c.memset(short_sid, 0x5A, c.sizeof(short_sid))
        lane, epoch, is_new = c.c_uint8(), c.c_uint32(), c.c_uint8()
        inspect = self.lib.l3ap2_gate_inspect_v2
        args = (gate, b"POST", b"", b"/test", cookie, 1000)
        self.assertEqual(inspect(*args, short_sid, c.sizeof(short_sid),
                                 c.byref(lane), c.byref(epoch), c.byref(is_new)), 0)
        self.assertEqual(bytes(short_sid), bytes([0x5A]) * len(short_sid))
        full_sid = (c.c_uint8 * SID_LEN)()
        self.assertEqual(inspect(*args, full_sid, c.sizeof(full_sid),
                                 c.byref(lane), c.byref(epoch), c.byref(is_new)), 1)
        self.assertEqual(bytes(full_sid), self.sid)

    def test_tun_name_capacity_is_checked_before_open(self):
        short_name = c.create_string_buffer(1)
        short_name[0] = b"Z"
        self.assertEqual(self.lib.l3ap2_tun_open_v2(None, short_name, len(short_name)), -1)
        self.assertEqual(short_name.raw, b"Z")

    def test_existing_python_signatures_use_actual_buffer_capacities(self):
        with self.assertRaises(ValueError):
            self.lib.l3ap2_session_init_auth(self.session, self.key[:-1], self.sid, 0)
        self.assertIsNone(self.lib.l3ap2_session_init_auth(self.session, self.key, self.sid, 0))
        self.assertEqual(self.lib.l3ap2_register_lane(self.session, 0, 0, 1, 0), 1)
        frames = (Frame * 2)()
        packet = bytes([0x45]) + bytes(47)
        # A pointer into the second frame has only one frame of capacity left.
        self.assertEqual(self.lib.l3ap2_send_ip(
            self.session, packet, len(packet), 0, c.byref(frames, c.sizeof(Frame))
        ), 0)
        misaligned = (Frame * 3)()
        self.assertEqual(self.lib.l3ap2_send_ip(
            self.session, packet, len(packet), 0, c.byref(misaligned, 1)
        ), 0)
        self.assertEqual(self.lib.l3ap2_send_ip(self.session, packet, len(packet) + 1, 0, c.byref(frames)), 0)
        self.assertEqual(self.lib.l3ap2_send_ip(self.session, packet, len(packet), 0, c.byref(frames)), 1)

        self.assertFalse(self.lib.l3ap2_gate_create(self.key[:-1], b"/test"))
        gate = self.lib.l3ap2_gate_create(self.key, b"/test")
        self.assertTrue(gate)
        self.addCleanup(self.lib.l3ap2_gate_close, gate)
        output = c.create_string_buffer(80)
        self.assertEqual(self.lib.l3ap2_issue_cookie(
            self.key, self.sid, 0, 1, 1000, self.nonce, output, len(output) + 1
        ), 0)
        self.assertGreater(self.lib.l3ap2_issue_cookie(
            self.key, self.sid, 0, 1, 1000, self.nonce, output, len(output)
        ), 0)
        cookie = b"__Host-sid=" + output.value
        lane, epoch, is_new = c.c_uint8(), c.c_uint32(), c.c_uint8()
        short_sid = (c.c_uint8 * (SID_LEN - 1))()
        args = (gate, b"POST", b"", b"/test", cookie, 1000)
        self.assertEqual(self.lib.l3ap2_gate_inspect(
            *args, c.byref(short_sid), c.byref(lane), c.byref(epoch), c.byref(is_new)
        ), 0)
        full_sid = (c.c_uint8 * SID_LEN)()
        self.assertEqual(self.lib.l3ap2_gate_inspect(
            *args, c.byref(full_sid), c.byref(lane), c.byref(epoch), c.byref(is_new)
        ), 1)
        self.assertEqual(bytes(full_sid), self.sid)
        with self.assertRaises(TypeError):
            self.lib.l3ap2_send_ip(self.session, packet, len(packet), 0, c.c_void_p(1))
        with self.assertRaises(TypeError):
            self.lib.l3ap2_send_ip(self.session, packet, len(packet), 0, bytes(c.sizeof(Frame) * 2))
        with self.assertRaises(TypeError):
            self.lib.l3ap2_issue_cookie(self.key, self.sid, 0, 2, 1000, self.nonce, bytes(80), 80)

    def test_unsafe_legacy_native_exports_are_not_present(self):
        native = c.CDLL(LIB_PATH)
        for name in (
            "l3ap2_session_init_auth", "l3ap2_send_ip", "l3ap2_gate_create",
            "l3ap2_gate_inspect", "l3ap2_issue_cookie", "l3ap2_tun_open",
        ):
            with self.subTest(name=name):
                with self.assertRaises(AttributeError):
                    getattr(native, name)


if __name__ == "__main__":
    unittest.main()
