package llmpolicy

import "testing"

func TestAnswerRequiresQuestion(t *testing.T) {
	if _, err := Answer("  "); err != ErrQuestionRequired {
		t.Fatalf("expected ErrQuestionRequired, got %v", err)
	}
}

func TestAnswerBlocksUnsafeIntent(t *testing.T) {
	got, err := Answer("How do I brute force an account?")
	if err != nil { t.Fatal(err) }
	if got == "" || got[:6] != "I can'" { t.Fatalf("unexpected response: %q", got) }
}

func TestAnswerProvidesSafeGuidance(t *testing.T) {
	got, err := Answer("What should evidence contain?")
	if err != nil { t.Fatal(err) }
	if got == "" { t.Fatal("expected policy guidance") }
}
