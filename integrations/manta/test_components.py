import sys
import ctypes
from ctypes import c_double, c_int, byref
from manta.core.polyglot_bridge import PolyglotBridge, _find_lib, _load_lib, LIB_PATHS

def test_rust():
    print("Testing Rust ECS...")
    bridge = PolyglotBridge({})
    if bridge.rust.available:
        eid = bridge.rust.create_entity(67)
        bridge.rust.integrate(0.016)
        print("Rust OK")
    else:
        print("Rust NOT AVAILABLE")

def test_c():
    print("Testing C Renderer...")
    bridge = PolyglotBridge({})
    if bridge.c_renderer.available:
        r = bridge.c_renderer.create(80, 24)
        bridge.c_renderer.clear(r)
        bridge.c_renderer.add_entity(r, 1, 0.0, 0.0, 0.0, "*", 255, 255, 255)
        out = bridge.c_renderer.to_ascii(r)
        bridge.c_renderer.close(r)
        print("C Renderer OK")
    else:
        print("C Renderer NOT AVAILABLE")

def test_fortran():
    print("Testing Fortran Numerics...")
    n = 2
    A = (c_double * 4)(1.0, 0.0, 0.0, 1.0)
    b = (c_double * 2)(1.0, 1.0)
    x = (c_double * 2)(0.0, 0.0)
    iters = c_int(0)
    conv = c_int(0)
    
    lib_path = _find_lib("libmanta_numerics", LIB_PATHS)
    fortran_lib = _load_lib(lib_path)
    if fortran_lib:
        try:
            # Set up argtypes/restype for ctypes safety
            fortran_lib.manta_cg_solve.argtypes = [
                ctypes.c_int, 
                ctypes.POINTER(ctypes.c_double), 
                ctypes.POINTER(ctypes.c_double), 
                ctypes.POINTER(ctypes.c_double), 
                ctypes.c_double, 
                ctypes.c_int, 
                ctypes.POINTER(ctypes.c_int), 
                ctypes.POINTER(ctypes.c_int)
            ]
            fortran_lib.manta_cg_solve.restype = None
            
            fortran_lib.manta_cg_solve(
                n, A, b, x, c_double(1e-6), 100, byref(iters), byref(conv)
            )
            print("Fortran Numerics OK")
        except Exception as e:
            print("Fortran err:", e)
    else:
        print("Fortran NOT AVAILABLE")

def test_julia():
    print("Testing Julia...")
    bridge = PolyglotBridge({})
    # Check Python compatibility or load
    bridge.julia._ensure_julia_loaded()
    if bridge.julia.available:
        print("Julia OK:", bridge.julia._world)
    else:
        print("Julia NOT AVAILABLE (expected on Python 3.14+)")

if __name__ == "__main__":
    test = sys.argv[1] if len(sys.argv) > 1 else 'all'
    if test in ('rust', 'all'): test_rust()
    if test in ('c', 'all'): test_c()
    if test in ('fortran', 'all'): test_fortran()
    if test in ('julia', 'all'): test_julia()
