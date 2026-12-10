//go:build !cgo

package unpack

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

type nativeResult struct {
	metadata    *byte
	metadataLen uintptr
	data        *byte
	dataLen     uintptr
	handle      uintptr
}

var (
	puregoOnce sync.Once
	puregoErr  error

	fnContextNew    func() uintptr
	fnContextCancel func(uintptr)
	fnContextFree   func(uintptr)
	fnCallInto      func(*byte, uintptr, uintptr, *nativeResult)
	fnResultFree    func(uintptr)
)

func libraryName() string {
	switch runtime.GOOS {
	case "windows":
		return "unpack.dll"
	case "darwin":
		return "libunpack.dylib"
	default:
		return "libunpack.so"
	}
}

func findLibrary() string {
	if p := os.Getenv("UNPACK_LIB"); p != "" {
		return p
	}
	name := libraryName()
	candidates := []string{
		filepath.Join("native", runtime.GOOS+"-"+runtime.GOARCH, name),
		filepath.Join("target", "release", name),
		name,
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return name
}

func initPurego() error {
	puregoOnce.Do(func() {
		lib, err := openLibrary(findLibrary())
		if err != nil {
			puregoErr = err
			return
		}
		purego.RegisterLibFunc(&fnContextNew, lib, "unpack_core_context_new")
		purego.RegisterLibFunc(&fnContextCancel, lib, "unpack_core_context_cancel")
		purego.RegisterLibFunc(&fnContextFree, lib, "unpack_core_context_free")
		purego.RegisterLibFunc(&fnCallInto, lib, "unpack_core_call_into")
		purego.RegisterLibFunc(&fnResultFree, lib, "unpack_core_result_free")
	})
	return puregoErr
}

func callNative(ctx context.Context, input []byte, action string, maxSize int64) (*response, error) {
	if err := initPurego(); err != nil {
		return nil, err
	}
	nativeCtx := fnContextNew()
	var mu sync.Mutex
	type outcome struct {
		result *response
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		defer func() {
			mu.Lock()
			if nativeCtx != 0 {
				fnContextFree(nativeCtx)
				nativeCtx = 0
			}
			mu.Unlock()
		}()
		var inputPtr *byte
		if len(input) > 0 {
			inputPtr = &input[0]
		}
		var result nativeResult
		fnCallInto(inputPtr, uintptr(len(input)), nativeCtx, &result)
		defer fnResultFree(result.handle)
		if ctx.Err() != nil {
			done <- outcome{err: ctx.Err()}
			return
		}
		if result.metadataLen > 2*1024*1024 || result.metadata == nil {
			done <- outcome{err: errors.New("invalid Rust metadata buffer")}
			return
		}
		metadata := append([]byte(nil), unsafe.Slice(result.metadata, result.metadataLen)...)
		decoded, err := decodeMetadata(metadata, int64(result.dataLen), action, maxSize)
		if err == nil && action == "unpack" {
			if result.dataLen != 0 && result.data == nil {
				err = errors.New("invalid Rust output buffer")
			} else if result.dataLen > 0 {
				decoded.Data = append([]byte(nil), unsafe.Slice(result.data, result.dataLen)...)
			} else {
				decoded.Data = []byte{}
			}
		}
		done <- outcome{decoded, err}
	}()
	select {
	case result := <-done:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return result.result, result.err
	case <-ctx.Done():
		mu.Lock()
		if nativeCtx != 0 {
			fnContextCancel(nativeCtx)
		}
		mu.Unlock()
		return nil, ctx.Err()
	}
}
