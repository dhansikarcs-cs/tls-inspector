from tls_inspector import inspect_tls, format_cert

def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description="inspect TLS handshake + certificate")
    parser.add_argument("host")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--timeout", type=float, default=5.0)
    args = parser.parse_args(argv)
    try:
        data = inspect_tls(args.host, args.port, timeout=args.timeout)
        print(f"TLS inspect: {data['host']}:{data['port']}")
        print(f"Protocol: {data['proto']}")
        print(f"Cipher:   {data['cipher'][0]} (bits {data['cipher'][2]})")
        print(format_cert(data['cert'], verified=data['verified']))
    except Exception as e:
        print(f"error: {e}"); return 2
    return 0

if __name__ == "__main__":
    import sys
    sys.exit(main())