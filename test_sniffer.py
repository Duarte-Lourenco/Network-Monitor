from scapy.all import sniff

def show(pkt):
    print(pkt.summary())

print("Capturando 5 pacotes...")
sniff(count=5, prn=show)
print("Captura terminada!")


from scapy.all import get_if_list

print("Interfaces disponíveis:")
for iface in get_if_list():
    print(iface)