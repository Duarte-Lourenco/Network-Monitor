from scapy.all import sniff

def show_packet(pkt):
    print(pkt.summary())

print("➡️ Capturando 5 pacotes... (move o rato, abre uma página, etc.)")
packets = sniff(prn=show_packet, count=5)
print("✅ Captura terminada!")
