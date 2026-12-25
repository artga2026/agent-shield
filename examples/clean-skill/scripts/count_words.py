import sys


def main(path):
    with open(path, "r", encoding="utf-8") as fh:
        print(len(fh.read().split()))


if __name__ == "__main__":
    main(sys.argv[1])
