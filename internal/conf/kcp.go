package conf

import (
	goerrors "errors"
	"fmt"
	"slices"
	"time"

	"paqet/internal/flog"

	"github.com/xtaci/kcp-go/v5"
)

type KCP struct {
	Mode         string `yaml:"mode"`
	NoDelay      int    `yaml:"nodelay"`
	Interval     int    `yaml:"interval"`
	Resend       int    `yaml:"resend"`
	NoCongestion int    `yaml:"nocongestion"`
	WDelay       bool   `yaml:"wdelay"`
	AckNoDelay   bool   `yaml:"acknodelay"`

	MTU    int `yaml:"mtu"`
	Rcvwnd int `yaml:"rcvwnd"`
	Sndwnd int `yaml:"sndwnd"`
	Dshard int `yaml:"dshard"`
	Pshard int `yaml:"pshard"`

	Block_ string `yaml:"block"`
	Key    string `yaml:"key"`

	Smuxbuf   int `yaml:"smuxbuf"`
	Streambuf int `yaml:"streambuf"`

	Smuxkalive_   int `yaml:"smuxkalive"`
	Smuxktimeout_ int `yaml:"smuxktimeout"`

	// keyOptional is set on servers with users, which may carry every key.
	keyOptional bool

	Smuxkalive   time.Duration  `yaml:"-"`
	Smuxktimeout time.Duration  `yaml:"-"`
	Block        kcp.BlockCrypt `yaml:"-"`
}

var validBlocks = []string{"aes", "aes-128", "aes-128-gcm", "aes-192", "salsa20", "blowfish", "twofish", "cast5", "3des", "tea", "xtea", "xor", "sm4", "none", "null"}

func (k *KCP) setDefaults(role string) {
	if k.Mode == "" {
		k.Mode = "fast"
	}
	if k.MTU == 0 {
		k.MTU = 1350
	}

	// The windows cap one session at window * MTU per round trip. The preset
	// modes measure what the path carries and send no more than that, so a
	// large cap costs neither latency nor resends. Without that (manual mode)
	// the whole send window goes out whatever the path can take.
	if k.Rcvwnd == 0 {
		k.Rcvwnd = 8192
	}
	if k.Sndwnd == 0 {
		switch {
		case k.Mode != "manual" || k.NoCongestion == 2:
			k.Sndwnd = 8192
		case role == "server":
			k.Sndwnd = 1024
		default:
			k.Sndwnd = 128
		}
	}

	// if k.Dshard == 0 {
	// 	k.Dshard = 10
	// }
	// if k.Pshard == 0 {
	// 	k.Pshard = 3
	// }

	if k.Block_ == "" {
		k.Block_ = "aes"
	}

	if k.Smuxbuf == 0 {
		k.Smuxbuf = 64 * 1024 * 1024
	}
	if k.Streambuf == 0 {
		k.Streambuf = 8 * 1024 * 1024
	}

	if k.Smuxkalive_ == 0 {
		k.Smuxkalive_ = 2
	}
	if k.Smuxktimeout_ == 0 {
		k.Smuxktimeout_ = 8
	}
}

func (k *KCP) validate() []error {
	var errors []error

	validModes := []string{"normal", "fast", "fast2", "fast3", "manual"}
	if !slices.Contains(validModes, k.Mode) {
		errors = append(errors, fmt.Errorf("KCP mode must be one of: %v", validModes))
	}
	if k.Mode != "manual" && (k.NoDelay != 0 || k.Interval != 0 || k.Resend != 0 || k.NoCongestion != 0 || k.WDelay || k.AckNoDelay) {
		flog.Warnf("KCP nodelay/interval/resend/nocongestion/wdelay/acknodelay are ignored unless mode is \"manual\" (mode is %q)", k.Mode)
	}

	if k.NoCongestion < 0 || k.NoCongestion > 2 {
		errors = append(errors, fmt.Errorf("KCP nocongestion must be 0 (KCP's own window), 1 (off) or 2 (rate-based window)"))
	}

	if k.MTU < 50 || k.MTU > 1500 {
		errors = append(errors, fmt.Errorf("KCP MTU must be between 50-1500 bytes"))
	}

	if k.Rcvwnd < 1 || k.Rcvwnd > 32768 {
		errors = append(errors, fmt.Errorf("KCP rcvwnd must be between 1-32768"))
	}
	if k.Sndwnd < 1 || k.Sndwnd > 32768 {
		errors = append(errors, fmt.Errorf("KCP sndwnd must be between 1-32768"))
	}

	if !slices.Contains(validBlocks, k.Block_) {
		errors = append(errors, fmt.Errorf("KCP encryption block must be one of: %v", validBlocks))
	}
	if !slices.Contains([]string{"none", "null"}, k.Block_) && len(k.Key) == 0 && !k.keyOptional {
		errors = append(errors, fmt.Errorf("KCP encryption key is required"))
	}
	b, err := newBlock(k.Block_, k.Key)
	if err != nil {
		errors = append(errors, err)
	}
	k.Block = b

	if k.Smuxbuf < 1024 {
		errors = append(errors, fmt.Errorf("KCP smuxbuf must be >= 1024 bytes"))
	}
	if k.Streambuf < 1024 {
		errors = append(errors, fmt.Errorf("KCP streambuf must be >= 1024 bytes"))
	}

	k.Smuxkalive = time.Duration(k.Smuxkalive_) * time.Second
	k.Smuxktimeout = time.Duration(k.Smuxktimeout_) * time.Second

	return errors
}

// Init applies defaults for role and validates k on its own, outside a full
// configuration file. It is used by tests and embedders.
func (k *KCP) Init(role string) error {
	k.setDefaults(role)
	return goerrors.Join(k.validate()...)
}
