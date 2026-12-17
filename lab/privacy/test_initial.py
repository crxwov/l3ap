"""Audit only the client Initial emitted by the local fixture."""

import unittest
from unittest.mock import patch

from aioquic.buffer import Buffer
from aioquic.quic.connection import QuicConnection
from aioquic.quic.crypto import CryptoPair
from aioquic.quic.packet import pull_quic_header
from aioquic.tls import pull_client_hello

from l3ap import connect


def first_offer(flight):
    hello = bytearray()
    for wire in flight:
        packet = Buffer(data=wire)
        header = pull_quic_header(packet, host_cid_length=8)
        keys = CryptoPair()
        keys.setup_initial(header.destination_cid, False, header.version)
        _, payload, _ = keys.decrypt_packet(
            wire[: header.packet_length], packet.tell(), 0
        )
        frames = Buffer(data=payload)
        if frames.pull_uint_var() != 6 or frames.pull_uint_var() != len(hello):
            raise ValueError("unexpected lab Initial layout")
        hello.extend(frames.pull_bytes(frames.pull_uint_var()))
    return pull_client_hello(Buffer(data=bytes(hello))).alpn_protocols


class InitialTest(unittest.TestCase):
    def test_public_offer(self):
        send = QuicConnection.datagrams_to_send
        captured = []

        def record(peer, now):
            datagrams = send(peer, now=now)
            if not captured and datagrams:
                captured.extend(data for data, _ in datagrams)
            return datagrams

        with patch.object(QuicConnection, "datagrams_to_send", record):
            connect("l3ap/1")
        self.assertEqual(first_offer(captured), ["l3ap/1"])
