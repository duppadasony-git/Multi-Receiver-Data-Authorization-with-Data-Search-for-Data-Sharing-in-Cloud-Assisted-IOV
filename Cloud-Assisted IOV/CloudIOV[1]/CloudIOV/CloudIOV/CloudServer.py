import socket 
from threading import Thread 
from socketserver import ThreadingMixIn
import socket
import pickle
from scipy.spatial import distance
from Wegman import * #importing Wegman carter authentication class

running = True
encrypted_data = None

def startCloudServer():
    class Cloud(Thread): 
 
        def __init__(self,ip,port): 
            Thread.__init__(self) 
            self.ip = ip 
            self.port = port
            print('Request received from Client IP : '+ip+' with port no : '+str(port)+"\n")        
         
        def run(self):
            global encrypted_data
            data = conn.recv(10000)
            data = pickle.loads(data)
            request_type = data[0]
            if request_type == "save":#cloud receive request to save encrypted data
                encrypted_data = data[1]
                conn.send("Encrypted Data Received".encode())
                print("Encrypted data received")
            elif request_type == "search": #cloud received request to perform search on encrypted data
                src = int(data[1])
                source_vehicle = encrypted_data[src] #getting source requesting vehcile location from encrypted data
                source_location = list(source_vehicle)
                results = []
                for i in range(len(encrypted_data)):
                    if i != src:
                        neighbors = encrypted_data[i]#getting encrypted locations of other vehicles
                        neighbor_location = list(neighbors)
                        dist = distance.euclidean(source_location, neighbor_location)#searching on encrypted data
                        results.append([i, dist]) #adding results           
                if len(results) > 0:
                    results = sorted(results, key=lambda x: x[1])
                output = ""    
                for i in range(0, 5):
                    output += str(results[i][0])+","
                if len(output) > 0:
                    output = output[0:len(output)-1]
                if len(output) == 0:
                    output = 'No nearest vehicles found'
                mac_tag_hex, nonce = getWegmanAuth(output.encode())#generating wegman carter authetication
                output = output+" "+mac_tag_hex
                conn.send(output.encode())#sending results back to vehiclee from cloud server                     
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM) 
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1) 
    server.bind(('localhost', 2222))
    print("Cloud Server Started\n\n")
    while running:
        server.listen(4)
        (conn, (ip,port)) = server.accept()
        newthread = Cloud(ip,port) 
        newthread.start() 
    
def startServer():
    Thread(target=startCloudServer).start()

startServer()

