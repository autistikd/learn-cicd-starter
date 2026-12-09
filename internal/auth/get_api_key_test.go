package auth

import (
	"errors"
	"net/http"
	"testing"
)

func TestGetAPIKey(t *testing.T) {
	tests := []struct {
		name        string
		headers     http.Header
		expectedKey string
		expectedErr error
	}{
		{
			name: "valid ApiKey header",
			headers: http.Header{
				"Authorization": []string{"ApiKey my-secret-api-key"},
			},
			expectedKey: "my-secret-api-key",
			expectedErr: nil,
		},
		{
			name:        "no authorization header",
			headers:     http.Header{},
			expectedKey: "",
			expectedErr: ErrNoAuthHeaderIncluded,
		},
		{
			name: "malformed header - wrong prefix",
			headers: http.Header{
				"Authorization": []string{"Bearer my-secret-api-key"},
			},
			expectedKey: "",
			expectedErr: errors.New("malformed authorization header"),
		},
		{
			name: "malformed header - missing key value",
			headers: http.Header{
				"Authorization": []string{"ApiKey"},
			},
			expectedKey: "",
			expectedErr: errors.New("malformed authorization header"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotKey, gotErr := GetAPIKey(tc.headers)

			if gotKey != tc.expectedKey {
				t.Fatalf("expected key %q, got %q", tc.expectedKey, gotKey)
			}

			if tc.expectedErr != nil {
				if gotErr == nil {
					t.Fatalf("expected error %q, got nil", tc.expectedErr)
				}
				// Use errors.Is for sentinel errors, fallback to string comparison for inline errors.New()
				if !errors.Is(gotErr, tc.expectedErr) && gotErr.Error() != tc.expectedErr.Error() {
					t.Fatalf("expected error %q, got %q", tc.expectedErr, gotErr)
				}
			} else if gotErr != nil {
				t.Fatalf("expected no error, got %q", gotErr)
			}
		})
	}
}
