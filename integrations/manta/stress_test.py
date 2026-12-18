import sys
import time
from manta.core.polyglot_bridge import PolyglotBridge, GameLoop

def log(msg):
    print(msg)
    sys.stdout.flush()

def run_stress_test():
    log("Starting polyglot game loop...")
    loop = GameLoop({})
    
    for i in range(10):
        log(f"Iteration {i}")
        loop.step()
        time.sleep(0.01)
    
if __name__ == '__main__':
    run_stress_test()
