
from modules.packet_capture import PacketCapture
from config import NETWORK_INTERFACE, PACKET_COUNT


def main():

    sniffer = PacketCapture(
        interface=NETWORK_INTERFACE,
        packet_count=PACKET_COUNT
    )

    sniffer.start_capture()


if __name__ == "__main__":
    main()
