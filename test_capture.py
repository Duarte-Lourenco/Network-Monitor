from scapy.all import sniff

def show(pkt):
    print(pkt.summary())

sniff(iface=r"\Device\NPF_{3558B8C3-CB8D-4F25-99EE-D2809CFB8E1D}", count=20, prn=show)