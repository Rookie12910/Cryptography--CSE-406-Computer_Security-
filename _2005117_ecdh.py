import random
import time
import statistics

#Primality Test
def is_prime(n, k=8):
    if n < 2:
        return False
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29]
    for prime in small_primes:
        if n == prime:
            return True
        if n % prime == 0:
            return False
    d = n - 1
    s = 0
    while d % 2 == 0:
        d = d // 2
        s = s + 1
    def try_composite(a):
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            return True
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                return True
        return False
    for _ in range(k):
        a = random.randrange(2, n - 1)
        if not try_composite(a):
            return False
    return True

def generate_random_prime(bits):
    while True:
        candidate = random.getrandbits(bits)
        candidate = candidate | (1 << (bits - 1)) | 1
        if is_prime(candidate):
            return candidate
        
def legendre_symbol(a, p):
    result = pow(a, (p - 1) // 2, p)
    if result == p - 1:
        return -1
    return result

#Tonelli-Shanks Algorithm
def tonelli_shanks(n, p):
    assert legendre_symbol(n, p) == 1, "No square root exists!"
    if p % 4 == 3:
        return pow(n, (p + 1) // 4, p)
    q = p - 1
    s = 0
    while q % 2 == 0:
        q = q // 2
        s = s + 1
    z = 2
    while legendre_symbol(z, p) != -1:
        z = z + 1
    c = pow(z, q, p)
    x = pow(n, (q + 1) // 2, p)
    t = pow(n, q, p)
    m = s
    while t != 1:
        i = 1
        temp = pow(t, 2, p)
        while temp != 1:
            temp = pow(temp, 2, p)
            i = i + 1
        b = pow(c, 2 ** (m - i - 1), p)
        x = (x * b) % p
        c = (b * b) % p
        t = (t * c) % p
        m = i
    return x

#Elliptic Curve Class
class Curve:
    def __init__(self, p, a, b):
        self.p = p  
        self.a = a 
        self.b = b 

    def is_on_curve(self, point):
        if point is None:
            return True
        x, y = point
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def add_points(self, P, Q):
        if P is None:
            return Q
        if Q is None:
            return P       
        x1, y1 = P
        x2, y2 = Q
        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None
        if P != Q:
            slope = ((y2 - y1) * pow(x2 - x1, -1, self.p)) % self.p
        else:
            slope = ((3 * x1 * x1 + self.a) * pow(2 * y1, -1, self.p)) % self.p
        x3 = (slope * slope - x1 - x2) % self.p
        y3 = (slope * (x1 - x3) - y1) % self.p
        return (x3, y3)

    def multiply_point(self, k, P):
        result = None  
        addend = P
        while k:
            if k & 1:
                result = self.add_points(result, addend)
            addend = self.add_points(addend, addend)
            k = k >> 1  
        return result

#Generate Random Curve and Base Point
def generate_curve(bits, seed=None):
    if seed is not None:
        random.seed(seed)
    p = generate_random_prime(bits)
    while True:
        a = random.randrange(p)
        b = random.randrange(p)
        if (4 * pow(a, 3, p) + 27 * pow(b, 2, p)) % p != 0:
            break
    curve = Curve(p, a, b)
    while True:
        x = random.randrange(p)
        rhs = (x * x * x + a * x + b) % p
        if legendre_symbol(rhs, p) != 1:
            continue
        y = tonelli_shanks(rhs, p)
        G = (x, y)
        if curve.is_on_curve(G):
            return curve, G

#Single Trial for ECDH
def ecdh_trial(curve, G):
    p = curve.p

    kA = random.randrange(1, p)
    start_A = time.time()
    A = curve.multiply_point(kA, G)
    time_A = (time.time() - start_A) * 1000 

    kB = random.randrange(1, p)
    start_B = time.time()
    B = curve.multiply_point(kB, G)
    time_B = (time.time() - start_B) * 1000

    start_R = time.time()
    shared_secret = curve.multiply_point(kA, B)
    time_R = (time.time() - start_R) * 1000

    return time_A, time_B, time_R

# Main function 
def main():
    key_sizes = [128, 192, 256]
    trials = 5
    seed = 117
    print("KeyBits | AvgTime(A) ms | AvgTime(B) ms | AvgTime(R) ms")    
    for size in key_sizes:
        times_A = []
        times_B = []
        times_R = []
        curve, G = generate_curve(size, seed)
        for _ in range(trials):
            tA, tB, tR = ecdh_trial(curve, G)
            times_A.append(tA)
            times_B.append(tB)
            times_R.append(tR)
        avg_A = statistics.mean(times_A)
        avg_B = statistics.mean(times_B)
        avg_R = statistics.mean(times_R)
        print(f"{size:6d} | {avg_A:12.3f} | {avg_B:12.3f} | {avg_R:12.3f}")

if __name__ == '__main__':
    main()