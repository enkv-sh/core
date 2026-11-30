package contract

import (
	"bytes"
	outputprotocol "enkv.sh/sdk/protocols/output"
)

func writeOutputTargetSections(target OutputTarget, w *outputWriter) {
	var mask uint8
	if len(target.WriteSettings) != 0 {
		mask |= 1
	}
	if len(target.ConsumerParameters) != 0 {
		mask |= 2
	}
	if target.WriteSemanticsID != "" {
		mask |= 4
	}
	w.u8(mask)
	if mask&1 != 0 {
		w.text(string(target.WriteSettings))
	}
	if mask&2 != 0 {
		w.text(string(target.ConsumerParameters))
	}
	if mask&4 != 0 {
		w.text(target.WriteSemanticsID)
	}
}

func readOutputTargetSections(r *cryptoReader, target *OutputTarget) {
	mask := r.u8()
	if mask & ^uint8(7) != 0 {
		r.err = ErrRecord
		return
	}
	if mask&1 != 0 {
		target.WriteSettings = bytes.Clone(r.blob(outputprotocol.MaximumPublicParameterBytes))
		if len(target.WriteSettings) == 0 {
			r.err = ErrRecord
		}
	}
	if mask&2 != 0 {
		target.ConsumerParameters = bytes.Clone(r.blob(outputprotocol.MaximumPublicParameterBytes))
		if len(target.ConsumerParameters) == 0 {
			r.err = ErrRecord
		}
	}
	if mask&4 != 0 {
		target.WriteSemanticsID = outputBlobString(r, 256)
	}
}

func outputTargetSectionBytes(target OutputTarget) int {
	length := len(target.TargetData)
	for _, section := range [][]byte{target.WriteSettings, target.ConsumerParameters, []byte(target.WriteSemanticsID)} {
		if len(section) != 0 {
			length += 4 + len(section)
		}
	}
	return length
}

// OutputTargetVariableBytes validates the bounded public purpose sections and
// returns their combined framed size with the opaque resource data.
func OutputTargetVariableBytes(target OutputTarget) (int, bool) {
	length := outputTargetSectionBytes(target)
	valid := length <= MaxOutputTargetDataBytes && outputprotocol.ValidPublicParameters(target.WriteSettings) && outputprotocol.ValidPublicParameters(target.ConsumerParameters) && (target.WriteSemanticsID == "" || outputIdentifierValid(target.WriteSemanticsID) && target.WriteSemanticsID != target.TargetContractID)
	return length, valid
}
