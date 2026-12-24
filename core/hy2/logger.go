package hy2

import (
	"fmt"
	"net"
	"strings"

	"github.com/InazumaV/V2bX/common/format"
	"github.com/InazumaV/V2bX/limiter"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

type serverLogger struct {
	Tag              string
	logger           *zap.Logger
	sessionAdmission bool
}

var logLevelMap = map[string]zapcore.Level{
	"debug": zapcore.DebugLevel,
	"info":  zapcore.InfoLevel,
	"warn":  zapcore.WarnLevel,
	"error": zapcore.ErrorLevel,
}

var logFormatMap = map[string]zapcore.EncoderConfig{
	"console": {
		TimeKey:        "time",
		LevelKey:       "level",
		NameKey:        "logger",
		MessageKey:     "msg",
		LineEnding:     zapcore.DefaultLineEnding,
		EncodeLevel:    zapcore.CapitalColorLevelEncoder,
		EncodeTime:     zapcore.RFC3339TimeEncoder,
		EncodeDuration: zapcore.SecondsDurationEncoder,
	},
	"json": {
		TimeKey:        "time",
		LevelKey:       "level",
		NameKey:        "logger",
		MessageKey:     "msg",
		LineEnding:     zapcore.DefaultLineEnding,
		EncodeLevel:    zapcore.LowercaseLevelEncoder,
		EncodeTime:     zapcore.EpochMillisTimeEncoder,
		EncodeDuration: zapcore.SecondsDurationEncoder,
	},
}

func (l *serverLogger) checkLimit(addr net.Addr, uuid string) {
	info, err := limiter.GetLimiter(l.Tag)
	if err != nil {
		// Node shutdown can remove the limiter before late stream events.
		return
	}
	key := format.UserTag(l.Tag, uuid)
	_, reject := info.CheckLimit(key, extractIPFromAddr(addr), addr.Network() == "tcp", true)
	// The real server checks the source during authentication. Request
	// events only refresh its online record. Keep the old flag for direct
	// callers that do not have a connection-bound traffic logger.
	if l.sessionAdmission {
		return
	}
	if v, ok := info.UserLimitInfo.Load(key); ok {
		v.(*limiter.UserLimitInfo).OverLimit.Store(reject)
	}
}

func (l *serverLogger) Connect(addr net.Addr, uuid string, tx uint64) {
	if !l.sessionAdmission {
		l.checkLimit(addr, uuid)
	}
	if entry := l.logger.Check(zap.InfoLevel, "client connected"); entry != nil {
		entry.Write(zap.String("addr", addr.String()), zap.String("uuid", uuid), zap.Uint64("tx", tx))
	}
}

func (l *serverLogger) Disconnect(addr net.Addr, uuid string, err error) {
	if entry := l.logger.Check(zap.InfoLevel, "client disconnected"); entry != nil {
		entry.Write(zap.String("addr", addr.String()), zap.String("uuid", uuid), zap.Error(err))
	}
}

func (l *serverLogger) TCPRequest(addr net.Addr, uuid, reqAddr string) {
	l.checkLimit(addr, uuid)
	if entry := l.logger.Check(zap.DebugLevel, "TCP request"); entry != nil {
		entry.Write(zap.String("addr", addr.String()), zap.String("uuid", uuid), zap.String("reqAddr", reqAddr))
	}
}

func (l *serverLogger) TCPError(addr net.Addr, uuid, reqAddr string, err error) {
	if err == nil {
		if entry := l.logger.Check(zap.DebugLevel, "TCP closed"); entry != nil {
			entry.Write(zap.String("addr", addr.String()), zap.String("uuid", uuid), zap.String("reqAddr", reqAddr))
		}
	} else {
		if entry := l.logger.Check(zap.DebugLevel, "TCP error"); entry != nil {
			entry.Write(zap.String("addr", addr.String()), zap.String("uuid", uuid), zap.String("reqAddr", reqAddr), zap.Error(err))
		}
	}
}

func (l *serverLogger) UDPRequest(addr net.Addr, uuid string, sessionId uint32, reqAddr string) {
	l.checkLimit(addr, uuid)
	if entry := l.logger.Check(zap.DebugLevel, "UDP request"); entry != nil {
		entry.Write(zap.String("addr", addr.String()), zap.String("uuid", uuid), zap.Uint32("sessionId", sessionId), zap.String("reqAddr", reqAddr))
	}
}

func (l *serverLogger) UDPError(addr net.Addr, uuid string, sessionId uint32, err error) {
	if err == nil {
		if entry := l.logger.Check(zap.DebugLevel, "UDP closed"); entry != nil {
			entry.Write(zap.String("addr", addr.String()), zap.String("uuid", uuid), zap.Uint32("sessionId", sessionId))
		}
	} else {
		if entry := l.logger.Check(zap.DebugLevel, "UDP error"); entry != nil {
			entry.Write(zap.String("addr", addr.String()), zap.String("uuid", uuid), zap.Uint32("sessionId", sessionId), zap.Error(err))
		}
	}
}

func initLogger(logLevel string, logFormat string) (*zap.Logger, error) {
	level, ok := logLevelMap[strings.ToLower(logLevel)]
	if !ok {
		return nil, fmt.Errorf("unsupported log level: %s", logLevel)
	}
	enc, ok := logFormatMap[strings.ToLower(logFormat)]
	if !ok {
		return nil, fmt.Errorf("unsupported log format: %s", logFormat)
	}
	c := zap.Config{
		Level:             zap.NewAtomicLevelAt(level),
		DisableCaller:     true,
		DisableStacktrace: true,
		Encoding:          strings.ToLower(logFormat),
		EncoderConfig:     enc,
		OutputPaths:       []string{"stderr"},
		ErrorOutputPaths:  []string{"stderr"},
	}
	logger, err := c.Build()
	if err != nil {
		return nil, fmt.Errorf("failed to initialize logger: %s", err)
	}
	return logger, nil
}

func extractIPFromAddr(addr net.Addr) string {
	switch v := addr.(type) {
	case *net.TCPAddr:
		return v.IP.String()
	case *net.UDPAddr:
		return v.IP.String()
	case *net.IPAddr:
		return v.IP.String()
	default:
		return ""
	}
}
