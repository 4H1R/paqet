//go:build !unix

package run

import "context"

func watchReload(context.Context, func()) {}
