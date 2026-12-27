import argparse
from datetime import datetime
from scapy.all import DNS, DNSQR, IP, IPv6, TCP, UDP, PcapWriter, sniff

def parse_args():
        parser = argparse.ArgumentParser()
        parser.add_argument("-f", "--filter", help="Filter packages")
        parser.add_argument("-i", "--iface", help="Interface to scann")
        parser.add_argument("-c", "--count", type=int, default=10, help="How mahy packages to scan")
        parser.add_argument("-w", "--write", help="Save a .pcap file")
        return parser.parse_args()

def format_packet(pkt):
        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        proto = "OTHER"
        endpoints = pkt.summary()

        if IP in pkt or IPv6 in pkt:
                ip_layer = pkt[IP] if IP in pkt else pkt[IPv6]
                src, dst = ip_layer.src, ip_layer.dst
                if TCP in pkt:
                        tcp = pkt[TCP]
                        proto = f"TCP({tcp.sprintf('%flags%')})"
                        endpoints = f"{src}:{tcp.sport} -> {dst}:{tcp.dport} len={len(pkt)}"
                elif UDP in pkt:
                        udp = pkt[UDP]
                        proto = "UDP"
                        endpoints = f"{src}:{udp.sport} -> {dst}:{udp.dport} len={len(pkt)}"
                else:
                        proto = "IP"
                        endpoints = f"{src} -> {dst} len={len(pkt)}"
        extra= ""
        if pkt.haslayer(DNS) and pkt[DNS].qr == 0 and pkt[DNS].qd:
                qname = pkt[DNSQR].qname.decode(errors="replace").rstrip(".")
                extra = f" DNS? {qname}"
        return f"[{ts}] {proto:<12} {endpoints}{extra}"
       

def main():
        args = parse_args()
        stats = {"count": 1}
        writer = PcapWriter(args.write, sync=True) if args.write else None


        def handle_packet(pkt):
            stats["count"] += 1
            print(format_packet(pkt))
            if args.write is not None:
                writer.write(pkt)
               
        try:
            sniff(
                    iface=args.iface,
                    filter=args.filter or None,
                    count=args.count,
                    store=False,
                    prn=handle_packet  )
        finally:
              if writer is not None:
                    writer.close()

        print(f"Packets scanned: {stats["count"]}")


if __name__ == "__main__":
    main()
