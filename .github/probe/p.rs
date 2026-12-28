use std::net::*;
use std::time::*;
fn main() {
    println!("args {:?}", std::env::args().nth(1));
    for (f, t) in [("0.0.0.0:0", "192.0.2.1:9"), ("0.0.0.0:0", "1.1.1.1:53"), ("[::]:0", "[2001:db8::1]:9"), ("0.0.0.0:0", "127.0.0.1:9")] {
        match UdpSocket::bind(f) {
            Ok(s) => println!("udp {t}: empty {:?}, x {:?}, x again {:?}, connect {:?} send {:?}", s.send_to(b"", t), s.send_to(b"x", t), s.send_to(b"x", t), s.connect(t), s.send(b"x")),
            Err(e) => println!("bind {f}: {e:?}"),
        }
    }
    // A real answer: a DNS question for example.com.
    let q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    for d in ["8.8.8.8:53", "1.1.1.1:53"] {
        let s = UdpSocket::bind("0.0.0.0:0").unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let sent = s.send_to(q, d);
        let mut b = [0; 512];
        println!("dns {d}: sent {sent:?} got {:?}", s.recv(&mut b));
    }
    for t in ["192.0.2.1:443", "1.1.1.1:443", "140.82.112.3:443", "[2001:db8::1]:443"] {
        let i = Instant::now();
        let r = TcpStream::connect_timeout(&t.parse().unwrap(), Duration::from_millis(3000));
        println!("tcp {t}: {:?} kind {:?} after {:?}", r.as_ref().map(|_| ()), r.as_ref().err().map(|e| e.kind()), i.elapsed());
    }
}
