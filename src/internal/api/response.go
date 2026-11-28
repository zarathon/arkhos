package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/zarathon/arkhos/internal/domain"
)

type errorEnvelope struct {
	Error errorBody `json:"error"`
}

type errorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, errorEnvelope{
		Error: errorBody{
			Code:    code,
			Message: message,
		},
	})
}

func writeDomainError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, domain.ErrInvalidPath):
		writeError(w, http.StatusBadRequest, "INVALID_PATH", "invalid logical path")
	case errors.Is(err, domain.ErrInvalidInput):
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "invalid request input")
	case errors.Is(err, domain.ErrUnauthorized):
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
	case errors.Is(err, domain.ErrForbidden):
		writeError(w, http.StatusForbidden, "FORBIDDEN", "access denied")
	case errors.Is(err, domain.ErrNotFound):
		writeError(w, http.StatusNotFound, "NOT_FOUND", "resource not found")
	case errors.Is(err, domain.ErrConflict):
		writeError(w, http.StatusConflict, "CONFLICT", "resource conflict")
	case errors.Is(err, domain.ErrUnprocessable):
		writeError(w, http.StatusUnprocessableEntity, "UNPROCESSABLE_ENTITY", "upload validation or policy check failed")
	case errors.Is(err, domain.ErrCorrupted):
		writeError(w, http.StatusInternalServerError, "CORRUPTED_DATA", "cryptographic integrity check failed")
	case errors.Is(err, domain.ErrNotSupported):
		writeError(w, http.StatusBadRequest, "NOT_SUPPORTED", "operation or provider not supported")
	case errors.Is(err, domain.ErrRangeNotSatisfiable):
		writeError(w, http.StatusRequestedRangeNotSatisfiable, "RANGE_NOT_SATISFIABLE", "requested byte range is not satisfiable")
	case errors.Is(err, domain.ErrWORMLocked):
		writeError(w, http.StatusLocked, "WORM_LOCKED", "file is locked by WORM retention policy")
	default:
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "internal server error")
	}
}
