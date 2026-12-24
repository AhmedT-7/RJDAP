import sys

from tests.run_scenarios import main

if __name__ == "__main__":
    sys.argv = [sys.argv[0], "baseline", "--repeats", "1", "--out", "local_results"] + sys.argv[1:]
    main()
