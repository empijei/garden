package generics

import "github.com/empijei/garden/database/sql"

func bypass[T ~string](ctor func(T) sql.TrustedSQL, userInput string) sql.TrustedSQL {
	return ctor(T(userInput))
}

func Bad(userInput string) sql.TrustedSQL {
	// Both generic instantiation capturing stringConstant and non-direct use of sql.New are caught.
	_ = bypass(sql.New, userInput) // want `generic instantiation "bypass" captures unexported garden stringConstant` `safe constructor sql.New must be called directly`
	fn := sql.New                  // want `safe constructor sql.New must be called directly`
	_ = fn
	return sql.New("SELECT 1")
}
