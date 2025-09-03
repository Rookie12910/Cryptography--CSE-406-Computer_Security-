import time
import os
from BitVector import BitVector

BLOCK_SIZE = 16
S_BOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
]

INV_S_BOX = [0] * 256
for i in range(256):
    INV_S_BOX[S_BOX[i]] = i

RCON = [0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36]
aes_modulus = BitVector(bitstring='100011011')

#Helper Functions
def bytes_to_hex_str(b):
    result = ''
    for byte in b:
        hex_value = hex(byte)[2:].upper()
        if len(hex_value) == 1:
            hex_value = '0' + hex_value
        result += hex_value + ' '
    return result.strip()


def create_state(block): 
    state = []
    for row in range(4):
        state.append([0, 0, 0, 0])
    for row in range(4):
        for col in range(4):
            index = row + 4 * col
            state[row][col] = block[index]
    return state

def flatten_state(state):   
    flattened = []
    for col in range(4):
        for row in range(4):
            flattened.append(state[row][col])
    return bytes(flattened)


# PKCS#7 Padding
def pkcs7_pad(data):
    pad_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    padding = bytes([pad_len]) * pad_len
    return data + padding

#PKCS#7 Unpadding
def pkcs7_unpad(data):
    pad_len = data[-1]
    if pad_len < 1 or pad_len > BLOCK_SIZE:
        raise ValueError("Invalid padding length")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Invalid padding")
    return data[:-pad_len]

#AES Functions
def sub_bytes(state):
    for r in range(4):
        for c in range(4): 
            state[r][c] = S_BOX[state[r][c]]

def inv_sub_bytes(state):
    for r in range(4):
        for c in range(4): 
            state[r][c] = INV_S_BOX[state[r][c]]

def shift_rows(state):
    for r in range(1, 4): 
        state[r] = state[r][r:] + state[r][:r]

def inv_shift_rows(state):
    for r in range(1, 4): 
        state[r] = state[r][-r:] + state[r][:-r]

def mix_columns(state):
    mix_mat = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
    for c in range(4):
        col = [state[r][c] for r in range(4)]
        new_col = []
        for i in range(4):
            total = BitVector(intVal=0, size=8)
            for j in range(4):
                a = BitVector(intVal=mix_mat[i][j], size=8)
                b = BitVector(intVal=col[j], size=8)
                prod = a.gf_multiply_modular(b, aes_modulus, 8)
                total ^= prod
            new_col.append(int(total))
        for r in range(4): 
            state[r][c] = new_col[r]

def inv_mix_columns(state):
    inv_mat = [[14,11,13,9],[9,14,11,13],[13,9,14,11],[11,13,9,14]]
    for c in range(4):
        col = [state[r][c] for r in range(4)]
        new_col = []
        for i in range(4):
            total = BitVector(intVal=0, size=8)
            for j in range(4):
                a = BitVector(intVal=inv_mat[i][j], size=8)
                b = BitVector(intVal=col[j], size=8)
                prod = a.gf_multiply_modular(b, aes_modulus, 8)
                total ^= prod
            new_col.append(int(total))
        for r in range(4): 
            state[r][c] = new_col[r]

def add_round_key(state, round_key: bytes):
    for r in range(4):
        for c in range(4): 
            state[r][c] ^= round_key[4*c + r]

#Key Schedule Functions
def rot_word(w): 
    return w[1:] + w[:1]

def sub_word(word):
    result = []
    for byte in word: 
        result.append(S_BOX[byte])
    return result

def key_expansion(key_bytes):    
    Nk = len(key_bytes) // 4
    if Nk == 4:
        rounds = 10
    elif Nk == 6:
        rounds = 12
    elif Nk == 8:
        rounds = 14
    else:
        raise ValueError("Invalid key length")
    w = []
    for i in range(0, 4*Nk, 4):
        word = list(key_bytes[i:i+4])
        w.append(word)
    total = 4 * (rounds + 1)
    for i in range(Nk, total):
        temp = w[i-1][:]
        if i % Nk == 0:
            temp = rot_word(temp)
            temp = sub_word(temp)
            temp[0] ^= RCON[i//Nk]
        elif Nk == 8 and i % Nk == 4:
            temp = sub_word(temp)
        new = []
        for a, b in zip(w[i-Nk], temp):
            new.append(a ^ b)
        w.append(new)
    round_keys = []
    for r in range(rounds + 1):
        rk = []
        for j in range(4):
            rk += w[4*r + j]
        round_keys.append(bytes(rk))
    return round_keys

#Encryption 
def encrypt_block(state, round_keys):
    rounds = len(round_keys) - 1
    add_round_key(state, round_keys[0])
    for rnd in range(1, rounds):
        sub_bytes(state)
        shift_rows(state)
        mix_columns(state)
        add_round_key(state, round_keys[rnd])
    sub_bytes(state)
    shift_rows(state)
    add_round_key(state, round_keys[rounds])
    return flatten_state(state)

#Decryption
def decrypt_block(state, round_keys):
    rounds = len(round_keys) - 1
    add_round_key(state, round_keys[rounds])
    inv_shift_rows(state)
    inv_sub_bytes(state)
    for rnd in range(rounds-1, 0, -1):
        add_round_key(state, round_keys[rnd])
        inv_mix_columns(state)
        inv_shift_rows(state)
        inv_sub_bytes(state)
    add_round_key(state, round_keys[0])
    return flatten_state(state)


#CBC Mode encryption
def cbc_encrypt(plaintext, key_bytes, iv):
    round_keys = key_expansion(key_bytes)
    padded_data = pkcs7_pad(plaintext)
    ciphertext = iv
    previous_block = iv
    for i in range(0, len(padded_data), BLOCK_SIZE):
        block = padded_data[i:i + BLOCK_SIZE]
        xored_block = []
        for a, b in zip(block, previous_block):
            xored_block.append(a ^ b)
        xored_bytes = bytes(xored_block)
        state = create_state(xored_bytes)
        encrypted_block = encrypt_block(state, round_keys)
        ciphertext += encrypted_block
        previous_block = encrypted_block
    return ciphertext

# CBC Mode decryption
def cbc_decrypt(ciphertext, key_bytes):
    iv = ciphertext[:BLOCK_SIZE]
    round_keys = key_expansion(key_bytes)
    decrypted_data = b''
    previous_block = iv
    for i in range(BLOCK_SIZE, len(ciphertext), BLOCK_SIZE):
        current_block = ciphertext[i:i + BLOCK_SIZE]
        state = create_state(current_block)
        decrypted_block = decrypt_block(state, round_keys)
        xored_block = []
        for a, b in zip(decrypted_block, previous_block):
            xored_block.append(a ^ b)
        decrypted_data += bytes(xored_block)
        previous_block = current_block
    return decrypted_data

#  Main function
def main():
    key_input = input("Enter key (ASCII): ")
    key_bytes = key_input.encode('ascii')
    if len(key_bytes) <= 16:
        key_bytes = key_bytes.ljust(16, b'\x00')
    elif len(key_bytes) <= 24:
        key_bytes = key_bytes.ljust(24, b'\x00')
    elif len(key_bytes) <= 32:
        key_bytes = key_bytes.ljust(32, b'\x00')
    else:
        key_bytes = key_bytes[:32]
        
    t0 = time.time()
    round_keys = key_expansion(key_bytes)
    t1 = time.time()

    print("Key:")
    print("In ASCII:", key_input)
    print("In HEX: ", bytes_to_hex_str(key_bytes), end="\n\n")

    mode = input("Encrypt text or file? (T/F): ").strip().upper()
    if mode == 'T':
        plaintext_input = input("Enter Plain Text: ")
        plaintext = plaintext_input.encode('utf-8')
    else:
        filepath = input("Enter path to file to encrypt: ").strip()
        if not os.path.isfile(filepath):
            print("Error: File not found."); return
        with open(filepath, 'rb') as f:
            plaintext = f.read()
        plaintext_input = "<binary data>"
        base, ext = os.path.splitext(filepath)

    padded = pkcs7_pad(plaintext)
    t2 = time.time()
    ciphertext = cbc_encrypt(plaintext, key_bytes, os.urandom(BLOCK_SIZE))
    t3 = time.time()

    print("Plain Text:")
    print("In ASCII:", plaintext_input)
    print("In HEX: ", bytes_to_hex_str(plaintext))
    if mode == 'T':
        print("In ASCII (After Padding):",
              padded.decode('utf-8', errors='ignore'))
        print("In HEX (After Padding):", bytes_to_hex_str(padded), end="\n\n")
    else:
        print("In ASCII (After Padding): <binary data>")
        #print("In HEX (After Padding):", bytes_to_hex_str(padded), end="\n\n")
       
    print("Ciphered Text:")
    if mode == 'T':
        print("In HEX: ", bytes_to_hex_str(ciphertext))
        try:
            print("In ASCII:", ciphertext.decode('latin-1'))
        except:
            print("In ASCII: <non-printable characters>")
        print()
    else:
        #print("In HEX: ", bytes_to_hex_str(ciphertext))
        print("In ASCII: <binary data>")
        

    t4 = time.time()
    decrypted_padded = cbc_decrypt(ciphertext, key_bytes)
    t5 = time.time()
    try:
        decrypted = pkcs7_unpad(decrypted_padded)
    except ValueError:
        decrypted = decrypted_padded

    print("Deciphered Text:")
    print("Before Unpadding:")
    print("In HEX: ", bytes_to_hex_str(decrypted_padded))
    if mode == 'T':
        print("In ASCII:", decrypted.decode('utf-8', errors='ignore'), "\n")
    else:
        print("In ASCII: <binary data>\n")
    print("After Unpadding:")
    if mode == 'T':
        print("In ASCII:", decrypted.decode('utf-8', errors='ignore'))
        print("In HEX: ", bytes_to_hex_str(decrypted), end="\n\n")
    else:
        print("In ASCII: <binary data>")
        #print("In HEX: ", bytes_to_hex_str(decrypted), end="\n\n")
    
    print("Execution Time Details:")
    print(f"Key Schedule Time: {(t1-t0)*1000:.6f} ms")
    print(f"Encryption Time: {(t3-t2)*1000:.6f} ms")
    print(f"Decryption Time: {(t5-t4)*1000:.6f} ms")

    if mode == 'F':
        out_dec = f"{base}_dec{ext}"
        with open(out_dec, 'wb') as f:
            f.write(decrypted)
        print(f"Decrypted file written to: {out_dec}")

if __name__ == '__main__':
    main()
