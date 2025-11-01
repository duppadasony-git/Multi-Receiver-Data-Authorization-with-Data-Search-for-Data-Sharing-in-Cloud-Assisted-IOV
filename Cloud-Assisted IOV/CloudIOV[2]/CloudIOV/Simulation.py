import tkinter
from tkinter import *
import math
import random
from threading import Thread 
from collections import defaultdict
from tkinter import ttk
import matplotlib.pyplot as plt
import numpy as np
import time
from tkinter import filedialog
from ecies.utils import generate_eth_key, generate_key
from ecies import encrypt, decrypt
import numpy as np
from scipy.spatial import distance
import socket
import pickle
import timeit
from Wegman import * #importing Wegman carter authentication class

global vehicle, labels, vehicle_x, vehicle_y, text, canvas, vehicle_list, root, num_nodes, tf1, nodes, running, keys, encrypted_data
option = 0
propose = []
existing = []

#function to generate partial & full keys
def GenerateKeys():
    partial_key = generate_eth_key()
    private_key = partial_key.to_hex() 
    public_key = partial_key.public_key.to_hex()
    return private_key, public_key

#function to encrypt data using plain text and public key
def encryptLocation(plainText, public_key):
    encrypted = encrypt(public_key, plainText)
    return encrypted

#function to decrypt data using private key and encrypted text
def decryptLocation(encrypt, private_key):
    decrypted = decrypt(private_key, encrypt)
    return decrypted

def generateKey():#function to generate keys for each vehicle
    global keys, nodes
    keys = []
    text.delete('1.0', END)
    for i in range(len(nodes)):
        private_key, public_key = GenerateKeys()
        keys.append([private_key, public_key])
        text.insert(END,"Vechicle ID : V"+str(i)+" Private Key : "+str(private_key)+"\nPublic Key : "+str(public_key)+"\n")
#functiion to generate trap door token using keys and encrypted location data
def generateToken(location, private_key, public_key):
    loc = []
    loc.append(int(location[0] / 100))
    loc.append(int(location[1] / 100))
    tokens = bytes(loc)
    encrypted = encryptLocation(tokens, public_key)
    return encrypted


def getDistance(iot_x,iot_y,x1,y1):
    flag = False
    for i in range(len(iot_x)):
        dist = math.sqrt((iot_x[i] - x1)**2 + (iot_y[i] - y1)**2)
        if dist < 60:
            flag = True
            break
    return flag    
    
def generateIOV():
    text.delete('1.0', END)
    global running, canvas
    global vehicle, labels, vehicle_x, vehicle_y, num_nodes, tf1, nodes
    vehicle = []
    vehicle_x = []
    vehicle_y = []
    labels = []
    nodes = []
    canvas.update()
    num_nodes = int(tf1.get().strip())
    running = True
    for i in range(0,num_nodes):
        run = True
        while run == True:
            x = random.randint(250, 600)
            y = random.randint(50, 600)
            flag = getDistance(vehicle_x,vehicle_y,x,y)
            if flag == False:
                nodes.append([x, y])
                vehicle_x.append(x)
                vehicle_y.append(y)
                run = False
                name = canvas.create_oval(x,y,x+40,y+40, fill="red")
                lbl = canvas.create_text(x+20,y-10,fill="darkblue",font="Times 8 italic bold",text="V"+str(i))
                labels.append(lbl)
                vehicle.append(name)    

def encryptData():
    text.delete('1.0', END)
    global keys, nodes, encrypted_data
    encrypted_data = []
    for i in range(len(nodes)):
        private_key, public_key = keys[i]
        location = nodes[i]
        encrypted = generateToken(location, private_key, public_key)
        encrypted_data.append(encrypted)
        text.insert(END,"Vehicle V"+str(i)+" Encrypted Data : "+str(encrypted_data)+"\n")
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(('localhost', 2222))
    data = []
    data.append("save")
    data.append(encrypted_data)
    data = pickle.dumps(data)
    s.sendall(data)
    data = s.recv(100)
    data = data.decode()
    text.insert(END, data)
    
def searchData():
    global encrypted_data, vehicle, labels, propose, existing, keys
    text.delete('1.0', END)
    source = int(mobile_list.get())
    src = int(mobile_list.get())
    source_vehicle = encrypted_data[src]
    source_location = list(source_vehicle)
    results = []
    temp = nodes[src]
    x = temp[0]
    y = temp[1]
    name = canvas.create_oval(x,y,x+40,y+40, fill="blue")
    lbl = canvas.create_text(x+20,y-10,fill="darkblue",font="Times 8 italic bold",text="V"+str(src))
    labels[src] = lbl
    vehicle[src]= name
    canvas.update()
    start = timeit.default_timer()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(('localhost', 2222))
    data = []
    data.append("search")
    data.append(str(src))
    data = pickle.dumps(data)
    s.sendall(data)
    data = s.recv(100)
    output = data.decode()
    arr = output.split(" ")
    end = timeit.default_timer()
    propose.append(end-start)
    for i in range(len(encrypted_data)):
        dec = encrypted_data[i]
        private_key, public_key = keys[i]
        decryptLocation(dec, private_key)
    end = timeit.default_timer()
    existing.append(end-start)    
    text.insert(END,"Nearest Top 5 Vehicles Searched from Encrypted Data\n")
    text.insert(END,arr[0]+"\n\n")
    text.insert(END,"Received Wegman Auth : "+arr[1]+"\n")
    text.insert(END,"Verifying Extension Wegman on Received Data using Received code\n\n")
    flag, mac_tag_hex = verifyWegman(arr[0].encode())
    if flag:
        text.insert(END,"Authentication Successful\n")
    else:
        text.insert(END,"Authentication Failed")

def graph():
    global propose, existing
    index = []
    for i in range(len(propose)):
        index.append(i+1)
    plt.plot(index, existing, label="Existing Time")     
    plt.plot(index, propose, label="Propose MR-DADS Time")
    plt.legend()
    plt.title("Existing & Propose Computation Time Chart")
    plt.xlabel("Algorithm Name")
    plt.ylabel("Computation Time")
    plt.show()

def Main():
    global root, tf1, text, canvas, mobile_list
    root = tkinter.Tk()
    root.geometry("1300x1200")
    root.title("Multi-Receiver Data Authorization With Data Search for Data Sharing in Cloud-Assisted IoV")
    root.resizable(True,True)
    font1 = ('times', 12, 'bold')

    canvas = Canvas(root, width = 1000, height = 700)
    canvas.pack()

    l2 = Label(root, text='Num Vehicles:')
    l2.config(font=font1)
    l2.place(x=820,y=10)

    tf1 = Entry(root,width=10)
    tf1.config(font=font1)
    tf1.place(x=970,y=10)

    l1 = Label(root, text='Vehicle ID:')
    l1.config(font=font1)
    l1.place(x=820,y=60)

    mid = []
    for i in range(0,100):
        mid.append(str(i))
    mobile_list = ttk.Combobox(root,values=mid,postcommand=lambda: mobile_list.configure(values=mid))
    mobile_list.place(x=970,y=60)
    mobile_list.current(0)
    mobile_list.config(font=font1)

    generateButton = Button(root, text="Generate IOV Network", command=generateIOV)
    generateButton.place(x=820,y=110)
    generateButton.config(font=font1)
    
    initButton = Button(root, text="Setup & Full Key Generation", command=generateKey)
    initButton.place(x=820,y=160)
    initButton.config(font=font1)

    registrationButton = Button(root, text="Encrypt & Outsource Location Data", command=encryptData)
    registrationButton.place(x=1060,y=160)
    registrationButton.config(font=font1)

    communicationButton = Button(root, text="Search Encrypted Data", command=searchData)
    communicationButton.place(x=820,y=210)
    communicationButton.config(font=font1)

    graphButton = Button(root, text="Time Consumption Graph", command=graph)
    graphButton.place(x=820,y=260)
    graphButton.config(font=font1)

    text=Text(root,height=18,width=60)
    scroll=Scrollbar(text)
    text.configure(yscrollcommand=scroll.set)
    text.place(x=820,y=310)    
    
    root.mainloop()
   
 
if __name__== '__main__' :
    Main ()
    
