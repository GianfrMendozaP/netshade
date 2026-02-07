#!/usr/bin/python3

# ADD FUNCTION TO VERIFY CHECKSUM, FUNCTION TO GET PAYLOAD.

def disassemble_packet(packet:bytes) -> tuple:

    data = {}

    data['IHL'] = get_header_length(packet)
    data['DSCP'], data['ECN'] = get_ToS(packet)
    data['TLENGTH'] = get_total_length(packet)
    data['ID'] = get_id(packet)
    data['FLAGS'], data['FOFFSET'] = get_flags_and_Foffset(packet)
    data['TtL'] = get_TtL(packet)
    data['PROTO'] = get_proto(packet)
    data['HCSUM'] = get_HCSum(packet)
    data['SrcIP'] = get_source(packet)
    data['DesIP'] = get_destination(packet)
    
    return data

def get_header_length(packet:bytes) -> int:
    data = packet[:2][1:] #IHL (INTERNET HEADER LENGTH)
    return int(data, 16)

def get_ToS(packet:bytes) -> tuple:
    data = packet[2:][:2] #SECOND BYTE
    
    binary = bin(int(data, 16))[2:].zfill(8)

    DSCP = binary[:6] #DIFFERENTIATED SERVICES CODE POINT
    ECN = binary[6:] #EXPLICIT CONGESTION NOTIFICATION
    return (DSCP, ECN)

def get_total_length(packet:bytes) -> int:
    data = packet[4:][:4]
    return int(data, 16)

def get_id(packet:bytes) -> hex:
    data = packet[8:][:4]
    return data

def get_flags_and_Foffset(packet:bytes) -> tuple:
    data = packet[12:][:4]
    binary = bin(int(data, 16))[2:].zfill(16)
    flags = binary[:3]
    flags = {'RESERVED': flags[0], 'DONT_FRAG': flags[1], 'MOREFRAGS': flags[2]}
    return (flags, binary[3:])

def get_TtL(packet:bytes) -> int:
    data = packet[16:][:2]
    return int(data, 16)

def get_proto(packet:bytes) -> hex:
    data = packet[18:][:2]
    return data

def get_HCSum(packet:bytes) -> hex:
    data = packet[20:][:4]
    return data

def get_source(packet:bytes) -> str:
    data = packet[24:][:8]
    binary = bin(int(data, 16))[2:].zfill(32)
    source = ''

    for i in range(0, 32, 8):
        octet = binary[i:][:8]
        source += f'{int(octet,2)}.'

    return source[:-1]

def get_destination(packet:bytes) -> str:
    data = packet[32:][:8]
    binary = bin(int(data, 16))[2:].zfill(32)
    destination = ''

    for i in range(0, 32, 8):
        octet = binary[i:][:8]
        destination += f'{int(octet,2)}.'

    return destination[:-1]

    
def main():
    packet = b'4500003C1C4640004006D4B1C0A80101C0A8010200D4004500000000000000'
    data = disassemble_packet(packet)
    print(data)

if __name__ == '__main__': main()



