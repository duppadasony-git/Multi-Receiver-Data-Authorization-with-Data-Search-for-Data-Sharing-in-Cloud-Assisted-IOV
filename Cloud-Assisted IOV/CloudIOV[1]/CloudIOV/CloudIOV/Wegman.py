from Crypto.Hash import Poly1305
from Crypto.Cipher import AES
from binascii import unhexlify

def getWegmanAuth(data):
    secret = 'keystogeneratewegmanauthenticati'.encode()
    mac = Poly1305.new(key=secret, cipher=AES)
    mac.update(data)
    mac_tag_hex = mac.hexdigest()
    return mac_tag_hex, mac.nonce.hex()

def verifyWegman(data):
    flag = False
    secret = 'keystogeneratewegmanauthenticati'.encode()
    mac_tag_hex, nonce = getWegmanAuth(data)
    nonce = unhexlify(nonce)
    mac = Poly1305.new(key=secret, nonce=nonce, cipher=AES, data=data)
    try:
        mac.hexverify(mac_tag_hex)
        flag = True
    except ValueError:
        print("The message or the key is wrong")
    return flag, mac_tag_hex

'''
mac_tag_hex, nonce = getWegmanAuth("welcome to java".encode())
flag, mac_tag_hex = verifyWegman("welcome to java".encode())
print(mac_tag_hex+" "+str(flag))

mac_tag_hex, nonce = getWegmanAuth("welcome to java".encode())
flag, mac_tag_hex = verifyWegman("welcome to java".encode())
print(mac_tag_hex+" "+str(flag))
'''
