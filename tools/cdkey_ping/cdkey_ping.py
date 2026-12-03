#!/usr/bin/env python3
"""Sends GS CD-key requests (CHALLENGE, ACTIVATION, AUTH, VALIDATION) to a ubi-gs CD-key
service over UDP and prints the replies. Use it to prove the UDP 7780 path works from the
game PC, independently of the game.

Usage:  python cdkey_ping.py <path to ubi-gs-master> [host] [port]
   e.g. python cdkey_ping.py "C:\\...\\ubi-gs\\ubi-gs-master" 192.168.1.113 7780

Only blowfish.py, data.py and utils.py from ubi-gs-master are used (no pip packages).
"""
import socket, sys

ref = sys.argv[1] if len(sys.argv) > 1 else '.'
HOST = sys.argv[2] if len(sys.argv) > 2 else '192.168.1.113'
PORT = int(sys.argv[3]) if len(sys.argv) > 3 else 7780
sys.path.insert(0, ref)
import utils                      # noqa: E402
from blowfish import Cipher       # noqa: E402
from data import List             # noqa: E402

BF = Cipher(b"SKJDHF$0maoijfn4i8$aJdnv1jaldifar93-AS_dfo;hjhC4jhflasnF3fnd")
NAMES = {1: 'CHALLENGE', 2: 'ACTIVATION', 3: 'AUTH', 4: 'VALIDATION'}


def request(msg_id, req_type, data):
  enc = BF.encrypt(List([str(msg_id), str(req_type), '1', data]).to_buf())
  return bytes([1]) + utils.write_u32_be(len(enc)) + enc


def parse(b):
  return List.from_buf(bytearray(BF.decrypt(b[5:])))


sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(3)
ok = 0
for t in (1, 2, 3, 4):
  sock.sendto(request(t, t, [b'x' * 16]), (HOST, PORT))
  try:
    res, src = sock.recvfrom(2048)
  except socket.timeout:
    print(f'{NAMES[t]:<11} -> no reply from {HOST}:{PORT} within 3 s')
    continue
  lst = parse(res).lst
  result = lst[3][0] if len(lst) > 3 and lst[3] else '?'
  good = result == '38'
  ok += good
  print(f'{NAMES[t]:<11} -> reply from {src[0]}:{src[1]}, result {result} ({"success" if good else "NOT success"})')

print('\nUDP CD-key path works.' if ok == 4 else '\nCD-key service did not answer every request.')
