package mainboilerplate

import (
	"io"
	"math"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// TestClientFlowControlWindows asserts the HTTP/2 windows a client actually
// advertises on the wire. gRPC's window options are coupled and silently
// ignore small values, so the options themselves prove little.
func TestClientFlowControlWindows(t *testing.T) {
	for _, tc := range []struct {
		streamWindow int32
		expectStream uint32 // Zero if SETTINGS_INITIAL_WINDOW_SIZE is not sent.
		description  string
	}{
		{0, 0, "unset keeps gRPC's static 64KB stream default"},
		{1 << 20, 1 << 20, "a configured stream window is advertised"},
		{minStreamWindowSize, minStreamWindowSize, "the minimum is accepted"},
	} {
		var cfg = AddressConfig{StreamWindowSize: tc.streamWindow}
		var opts, err = cfg.flowControlDialOptions()
		require.NoError(t, err, tc.description)

		var streamWindow, connIncrement = probeClientWindows(t, opts)
		require.Equal(t, tc.expectStream, streamWindow, tc.description)
		// The connection window opens at the protocol default of 65535, and is
		// always extended to effectively disable connection-level flow control.
		require.Equal(t, uint32(math.MaxInt32-65535), connIncrement, tc.description)
	}

	for _, invalid := range []int32{1, minStreamWindowSize - 1, -1} {
		var cfg = AddressConfig{StreamWindowSize: invalid}
		var _, err = cfg.flowControlDialOptions()
		require.Error(t, err, "stream window %d", invalid)
	}
}

// probeClientWindows accepts a gRPC client connection on a raw HTTP/2
// listener, returning the stream window the client advertises via SETTINGS
// and the increment by which it extends the connection window. Either is zero
// if not sent.
func probeClientWindows(t *testing.T, opts []grpc.DialOption) (streamWindow, connIncrement uint32) {
	var ln, err = net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	cc, err := grpc.NewClient(ln.Addr().String(), append([]grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	}, opts...)...)
	require.NoError(t, err)
	defer cc.Close()
	cc.Connect()

	conn, err := ln.Accept()
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))

	var preface = make([]byte, len(http2.ClientPreface))
	_, err = io.ReadFull(conn, preface)
	require.NoError(t, err)

	// The client writes its SETTINGS and any connection-level WINDOW_UPDATE
	// before it reads ours, so its ACK of our SETTINGS bounds the read
	// without waiting out the deadline.
	var framer = http2.NewFramer(conn, conn)
	require.NoError(t, framer.WriteSettings())

	for {
		var frame, err = framer.ReadFrame()
		if err != nil {
			break
		}
		if f, ok := frame.(*http2.SettingsFrame); ok && f.IsAck() {
			break
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if v, ok := f.Value(http2.SettingInitialWindowSize); ok {
				streamWindow = v
			}
		case *http2.WindowUpdateFrame:
			if f.StreamID == 0 {
				connIncrement = f.Increment
			}
		}
	}
	return streamWindow, connIncrement
}
