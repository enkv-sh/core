package contract

func PublicKeySelectorShapeValid(selector string) bool { return keySelectorError(selector) == nil }
