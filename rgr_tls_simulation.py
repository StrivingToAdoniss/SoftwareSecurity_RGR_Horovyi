import socket
import threading
import time
import json
import os
import base64
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

CHUNK_SIZE = 128
ROOT_CA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)

def generate_rsa_keys():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = private.public_key()
    return private, public

def serialize_public_key(pub_key):
    return pub_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode('utf-8')

def load_public_key(pem_data):
    return serialization.load_pem_public_key(pem_data.encode('utf-8'))

def sign_data(private_key, data):
    return private_key.sign(
        data,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )

def verify_signature(public_key, data, signature):
    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False

def encrypt_rsa(public_key, plaintext):
    return public_key.encrypt(
        plaintext,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )

def decrypt_rsa(private_key, ciphertext):
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )

class SecureNode:
    def __init__(self, name, port, neighbors=None):
        self.name = name
        self.host = '127.0.0.1'
        self.port = port
        self.neighbors = neighbors if neighbors else []
        
        self.private_key, self.public_key = generate_rsa_keys()
        pub_pem = serialize_public_key(self.public_key).encode('utf-8')
        self.cert_signature = sign_data(ROOT_CA_KEY, pub_pem)
        
        self.session_keys = {}
        self.seen_messages = set()
        
        self.running = True
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind((self.host, self.port))
        self.sock.listen(5)
        
        threading.Thread(target=self.listen_server, daemon=True).start()
        print(f"[{self.name}] Started on port {self.port}. Neighbors: {self.neighbors}")

    def send_fragmented(self, sock, data_bytes):
        total_sent = 0
        while total_sent < len(data_bytes):
            chunk = data_bytes[total_sent:total_sent + CHUNK_SIZE]
            sock.sendall(chunk)
            total_sent += len(chunk)
            time.sleep(0.05)

    def receive_all(self, sock):
        data = b""
        sock.settimeout(2.0)
        try:
            while True:
                chunk = sock.recv(CHUNK_SIZE)
                if not chunk: break
                data += chunk
                if len(chunk) < CHUNK_SIZE: break
        except socket.timeout:
            pass
        return data

    def listen_server(self):
        while self.running:
            try:
                client, addr = self.sock.accept()
                threading.Thread(target=self.handle_connection, args=(client,), daemon=True).start()
            except:
                break

    def handle_connection(self, conn):
        try:
            data = self.receive_all(conn)
            msg = json.loads(data.decode())
            
            if msg['type'] == 'BROADCAST':
                self.handle_broadcast(msg)
                return
                
            if msg['type'] != 'CLIENT_HELLO': return

            client_random = base64.b64decode(msg['random'])
            print(f"[{self.name}] Received CLIENT_HELLO from {msg.get('sender', 'Unknown')}")

            server_random = os.urandom(16)
            server_hello = {
                'type': 'SERVER_HELLO',
                'random': base64.b64encode(server_random).decode(),
                'cert': serialize_public_key(self.public_key),
                'signature': base64.b64encode(self.cert_signature).decode()
            }
            self.send_fragmented(conn, json.dumps(server_hello).encode())

            data = self.receive_all(conn)
            msg = json.loads(data.decode())
            enc_premaster = base64.b64decode(msg['premaster'])
            premaster = decrypt_rsa(self.private_key, enc_premaster)

            session_key = hashes.Hash(hashes.SHA256())
            session_key.update(client_random + server_random + premaster)
            shared_key = session_key.finalize()[:16]
            
            print(f"[{self.name}] Handshake complete. Channel secured.")
            
            encrypted_data_raw = self.receive_all(conn)
            if encrypted_data_raw:
                payload = json.loads(encrypted_data_raw.decode())
                iv = base64.b64decode(payload['iv'])
                cipher_text = base64.b64decode(payload['data'])
                
                cipher = Cipher(algorithms.AES(shared_key), modes.CFB(iv))
                decryptor = cipher.decryptor()
                decrypted_msg = decryptor.update(cipher_text) + decryptor.finalize()
                print(f"[{self.name}] 🔓 Decrypted message: {decrypted_msg.decode()}")

        except Exception as e:
            print(f"[{self.name}] Connection error: {e}")
        finally:
            conn.close()

    def initiate_handshake(self, target_port, message):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.connect((self.host, target_port))
            
            client_random = os.urandom(16)
            hello = {'type': 'CLIENT_HELLO', 'random': base64.b64encode(client_random).decode(), 'sender': self.name}
            self.send_fragmented(sock, json.dumps(hello).encode())
            
            data = self.receive_all(sock)
            srv_msg = json.loads(data.decode())
            server_random = base64.b64decode(srv_msg['random'])
            server_pub_pem = srv_msg['cert']
            server_sig = base64.b64decode(srv_msg['signature'])
            
            root_pub = ROOT_CA_KEY.public_key()
            if not verify_signature(root_pub, server_pub_pem.encode(), server_sig):
                print(f"[{self.name}] ❌ ERROR: Server certificate invalid!")
                return
            print(f"[{self.name}] ✅ Server certificate verified.")
            
            server_pub_key = load_public_key(server_pub_pem)
            
            premaster = os.urandom(16)
            enc_premaster = encrypt_rsa(server_pub_key, premaster)
            msg = {'type': 'KEY_EXCHANGE', 'premaster': base64.b64encode(enc_premaster).decode()}
            self.send_fragmented(sock, json.dumps(msg).encode())
            
            session_key_h = hashes.Hash(hashes.SHA256())
            session_key_h.update(client_random + server_random + premaster)
            shared_key = session_key_h.finalize()[:16]
            
            iv = os.urandom(16)
            cipher = Cipher(algorithms.AES(shared_key), modes.CFB(iv))
            encryptor = cipher.encryptor()
            encrypted_msg = encryptor.update(message.encode()) + encryptor.finalize()
            
            final_payload = {
                'iv': base64.b64encode(iv).decode(),
                'data': base64.b64encode(encrypted_msg).decode()
            }
            self.send_fragmented(sock, json.dumps(final_payload).encode())
            print(f"[{self.name}] Encrypted message sent.")
            
            sock.close()
            
        except Exception as e:
            print(f"[{self.name}] Client error: {e}")

    def broadcast_message(self, message_text, origin_id=None):
        msg_id = hash(message_text + str(time.time()))
        packet = {
            'type': 'BROADCAST',
            'id': msg_id,
            'origin': self.name,
            'content': message_text,
            'path': [self.name]
        }
        self.handle_broadcast(packet)

    def handle_broadcast(self, packet):
        msg_id = packet['id']
        if msg_id in self.seen_messages:
            return
        
        self.seen_messages.add(msg_id)
        print(f"[{self.name}] 📢 BROADCAST received: '{packet['content']}'. Path: {packet['path']}")
        
        packet['path'].append(self.name)
        for neighbor_port in self.neighbors:
            try:
                threading.Thread(target=self.send_broadcast_packet, args=(neighbor_port, packet)).start()
            except:
                pass

    def send_broadcast_packet(self, port, packet):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.connect(('127.0.0.1', port))
            self.send_fragmented(s, json.dumps(packet).encode())
            s.close()
        except:
            pass

def main():
    print("=== STARTING TLS AND MESH SIMULATION ===")
    
    node_a = SecureNode("NodeA", 5000, [5001, 5004])
    node_b = SecureNode("NodeB", 5001, [5000, 5002])
    node_c = SecureNode("NodeC", 5002, [5001, 5003])
    node_d = SecureNode("NodeD", 5003, [5002, 5004])
    node_e = SecureNode("NodeE", 5004, [5003, 5000])
    
    time.sleep(1)
    
    print("\n--- SCENARIO 1: Direct TLS connection A -> B ---")
    node_a.initiate_handshake(5001, "Hello, this is a secret message for B!")
    
    time.sleep(2)
    
    print("\n--- SCENARIO 2: Direct TLS connection A -> C ---")
    node_a.initiate_handshake(5002, "Hello NodeC, this is NodeA!")
    
    time.sleep(2)
    
    print("\n--- SCENARIO 3: Broadcast with routing ---")
    print("NodeA sends a message to everyone. It must reach NodeC via NodeB.")
    node_a.broadcast_message("Attention everyone! This is a broadcast!")
    
    time.sleep(5)
    print("\n=== FINISHED ===")
    os._exit(0)

if __name__ == "__main__":
    main()