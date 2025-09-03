import sys
import socket
import os
import struct
import _2005117_aes      
import _2005117_ecdh     

HOST = '127.0.0.1'   
PORT = 117   
KEY_SIZE_BITS = 128

# Derive AES key
def derive_key(shared_point, key_size_bits=128): 
    key_size_bytes = key_size_bits // 8
    x, y = shared_point
    x_bytes = x.to_bytes((x.bit_length() + 7) // 8, 'little')    
    if len(x_bytes) < key_size_bytes:
        x_bytes = x_bytes.ljust(key_size_bytes, b"\x00")    
    return x_bytes[:key_size_bytes]

# Send data 
def send_msg(sock, data):
    msg_length = len(data)
    sock.sendall(struct.pack('!I', msg_length))
    sock.sendall(data)

# Receive data
def recv_msg(sock):
    length_bytes = sock.recv(4)
    if not length_bytes:
        return b''
    msg_length = struct.unpack('!I', length_bytes)[0]
    received = b''
    while len(received) < msg_length:
        chunk = sock.recv(msg_length - len(received))
        if not chunk:
            break
        received += chunk
    return received

# Alice
def run_alice():
    print("[Alice] Starting...\n")
    curve, G = _2005117_ecdh.generate_curve(KEY_SIZE_BITS, seed=117)
    print(f"[Alice] Using curve over p={curve.p}")
    kA = _2005117_ecdh.random.randrange(1, curve.p)
    A = curve.multiply_point(kA, G)

    with socket.socket() as s:
        s.connect((HOST, PORT))
        print("[Alice] Connected to Bob.")
        params = f"{curve.a},{curve.b},{curve.p},{G[0]},{G[1]}".encode()
        send_msg(s, params)
        send_msg(s, f"{A[0]},{A[1]}".encode())
        raw = recv_msg(s).decode()
        xB_str, yB_str = raw.split(',')
        B = (int(xB_str), int(yB_str))
        print(f"[Alice] Received B = {B}.")
        shared = curve.multiply_point(kA, B)
        key = derive_key(shared, KEY_SIZE_BITS)
        print(f"[Alice] Shared AES key: {key.hex()}\n")

        while True:
            choice = input("Send Text or File? (T/F, q to quit): ").strip().upper()
            if choice == 'Q':
                print("[Alice] Quitting."); break

            if choice == 'T':
                txt = input("Enter message: ")
                header = b"TEXT\n"
                body = txt.encode('utf-8')

            elif choice == 'F':
                path = input("Enter filepath: ").strip()
                if not os.path.isfile(path):
                    print("File not found."); continue
                filename = os.path.basename(path).encode('utf-8')
                header = b"FILE:" + filename + b"\n"
                with open(path, 'rb') as f:
                    body = f.read()
            else:
                print("Invalid choice."); continue

            payload = header + body
            ct = _2005117_aes.cbc_encrypt(payload, key, os.urandom(_2005117_aes.BLOCK_SIZE))
            send_msg(s, ct)
            print("[Alice] Encrypted payload sent.\n")

# Bob
def run_bob():
    print("[Bob] Starting...\n")
    with socket.socket() as s:
        s.bind((HOST, PORT))
        s.listen(1)
        print(f"[Bob] Listening on {HOST}:{PORT}...")
        conn, addr = s.accept()
        with conn:
            print(f"[Bob] Connected by {addr}.")
            params = recv_msg(conn).decode()
            a_str,b_str,p_str,xG_str,yG_str = params.split(',')
            curve = _2005117_ecdh.Curve(int(p_str), int(a_str), int(b_str))
            G = (int(xG_str), int(yG_str))

            rawA = recv_msg(conn).decode()
            A = tuple(map(int, rawA.split(',')))
            print(f"[Bob] Received A = {A}.")

            kB = _2005117_ecdh.random.randrange(1, curve.p)
            B = curve.multiply_point(kB, G)
            send_msg(conn, f"{B[0]},{B[1]}".encode())
            print(f"[Bob] Sent B = {B}.\n")

            shared = curve.multiply_point(kB, A)
            key = derive_key(shared, KEY_SIZE_BITS)
            print(f"[Bob] Shared AES key: {key.hex()}\n")

            while True:
                ct = recv_msg(conn)
                if not ct:
                    print("[Bob] Connection closed. Exiting."); break
                pt_padded = _2005117_aes.cbc_decrypt(ct, key)
                payload = _2005117_aes.pkcs7_unpad(pt_padded)
                header, body = payload.split(b'\n', 1)
                if header == b"TEXT":
                    text = body.decode('utf-8', errors='ignore')
                    print(f"[Bob] Received TEXT: {text}\n")

                elif header.startswith(b"FILE:"):
                    fname = header.split(b":",1)[1].decode('utf-8')
                    out_path = f"received_{fname}"
                    with open(out_path, 'wb') as f:
                        f.write(body)
                    print(f"[Bob] Received FILE; saved as {out_path}\n")

                else:
                    print("[Bob] Unknown payload type.\n")

# Main function
if __name__ == '__main__':
    if len(sys.argv)!=2 or sys.argv[1] not in ('alice','bob'):
        print("Usage: python cryptoSys_2005117.py [alice|bob]")
        sys.exit(1)
    if sys.argv[1]=='alice':
        run_alice()
    else:
        run_bob()

