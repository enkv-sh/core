// Package providercell supplies the qualified compositions used by offline state fixtures.
package providercell

import "enkv.sh/core/contract"

func Contracts(family contract.Family) contract.ProviderContracts {
	var store, trust, kms string
	switch family {
	case contract.AWS:
		store, trust, kms = "aws-s3-regional-v2", "aws-kms-p256-v1", "aws-kms-rsa3072-oaep-sha256"
	case contract.GCP:
		store, trust, kms = "gcp-gcs-json-v2", "gcp-cloudkms-p256-v1", "gcp-kms-rsa3072-oaep-sha256"
	default:
		return contract.ProviderContracts{}
	}
	id := func(k contract.ProviderContractKind, namespace string) contract.ID {
		v, err := contract.ProviderContractID(k, namespace, 1)
		if err != nil {
			panic(err)
		}
		return v
	}
	return contract.ProviderContracts{Code: family, Store: id(contract.StoreContract, store), Trust: id(contract.TrustContract, trust), KMS: id(contract.KMSContract, kms)}
}
