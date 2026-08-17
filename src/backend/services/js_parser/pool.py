import subprocess
import queue
import os
from utils.logger import get_logger

log = get_logger()

class NodePool:
    def __init__(self, pool_size=15):
        self.pool = queue.Queue(maxsize=pool_size)
        self.procs = []
        js_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "parsers", "js_parser.js")
        
        for _ in range(pool_size):
            p = subprocess.Popen(["node", js_script, "--daemon"], 
                                 stdin=subprocess.PIPE, 
                                 stdout=subprocess.PIPE, 
                                 text=True, bufsize=1)
            self.procs.append(p)
            self.pool.put(p)

    def acquire(self):
        return self.pool.get()

    def release(self, p):
        self.pool.put(p)

    def recreate(self, old_p):
        try:
            old_p.stdin.close()
            old_p.terminate()
            old_p.wait(timeout=1)
        except Exception:
            pass
        
        if old_p in self.procs:
            self.procs.remove(old_p)
            
        js_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "parsers", "js_parser.js")
        new_p = subprocess.Popen(["node", js_script, "--daemon"], 
                             stdin=subprocess.PIPE, 
                             stdout=subprocess.PIPE, 
                             text=True, bufsize=1)
        self.procs.append(new_p)
        return new_p

    def shutdown(self):
        for p in self.procs:
            try:
                p.stdin.close()
                p.terminate()
                p.wait(timeout=1)
            except Exception as e:
                log.warning(f"Failed to cleanly terminate Node daemon process: {e}")
