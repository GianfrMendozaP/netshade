#!/usr/bin/python3

import argparse

def start():

    parser = argparse.ArgumentParser(prog='webshade', description='webshade is a VPN that works on the network layer of the TCP/IP model. It handles the following protocols: IPv4, IPv6, ICMP, IPsec, L2TP, OSPF, and BGP', epilog='hope it works for you ...')

    parser.parse_args()

def main():
    start() 

if __name__ == '__main__': main()
