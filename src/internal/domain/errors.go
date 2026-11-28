package domain

import "errors"

// Sentinel domain errors mapped to HTTP status codes by the API layer.
var (
	ErrInvalidInput        = errors.New("invalid input")
	ErrInvalidPath         = errors.New("invalid logical path")
	ErrUnauthorized        = errors.New("unauthorized")
	ErrForbidden           = errors.New("forbidden")
	ErrNotFound            = errors.New("not found")
	ErrConflict            = errors.New("conflict")
	ErrUnprocessable       = errors.New("unprocessable entity")
	ErrCorrupted           = errors.New("corrupted data")
	ErrNotSupported        = errors.New("not supported")
	ErrRangeNotSatisfiable = errors.New("requested range not satisfiable")
	ErrWORMLocked          = errors.New("file is locked by WORM retention policy")
)
