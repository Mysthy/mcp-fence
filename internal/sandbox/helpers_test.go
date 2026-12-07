package sandbox

import (
	"net"
	"time"
)

func dialProbe(addr string) (net.Conn, error) {
	return net.DialTimeout("tcp", addr, 2*time.Second)
}
