import sys
import time

def main():
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue
            
        if line.startswith("EXECUTE|"):
            cmd = line.split("|")[1]
            if cmd == "CRASH":
                sys.exit(1)
            elif cmd == "HANG":
                time.sleep(10)
                print("IPC_DONE")
                sys.stdout.flush()
            elif cmd == "SPAM":
                for i in range(100):
                    print(f'{{"type": "test", "val": {i}}}')
                print("IPC_DONE")
                sys.stdout.flush()
            elif cmd == "NO_NEWLINE":
                sys.stdout.write('{"incomplete": true}')
                sys.stdout.flush()
                # Simulate hang after incomplete
                time.sleep(10)
            else:
                print(f'{{"success": "{cmd}"}}')
                print("IPC_DONE")
                sys.stdout.flush()

if __name__ == "__main__":
    main()
