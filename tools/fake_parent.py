"""fake_parent.py: stand in for a parent in the soulseek search tree.

Accepts one D connection, announces a branch level and root, then sends
one plain distributed search and one wrapped in an embedded message.
"""
import socket, struct, sys, time

def s(text):
    raw = text.encode()
    return struct.pack('<I', len(raw)) + raw

def frame(code, body):
    return struct.pack('<IB', len(body) + 1, code) + body

port = int(sys.argv[1])
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('0.0.0.0', port))
srv.listen(1)
srv.settimeout(40)
conn, addr = srv.accept()
size = struct.unpack('<I', conn.recv(4))[0]
init = conn.recv(size)
print('peer init:', init)
search = lambda token: struct.pack('<I', 49) + s('peer-test') + struct.pack('<I', token) + s('urbit earth')
conn.sendall(frame(4, struct.pack('<I', 3)))
conn.sendall(frame(5, s('some-root')))
conn.sendall(frame(3, search(777)))
time.sleep(1)
conn.sendall(frame(93, bytes([3]) + search(778)))
time.sleep(3)
print('done')
