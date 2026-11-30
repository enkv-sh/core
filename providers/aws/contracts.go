package awsprovider

import (
	"enkv.sh/core/contract"
	"enkv.sh/providers/aws/keyselector"
	"enkv.sh/providers/aws/storeconfig"
)

// Version identifies this provider build independently of its durable contracts.
const Version = "v0.1.3"

// Contracts declares the durable provider semantics qualified by this build.
func Contracts() contract.ProviderContracts {
	return providerContracts
}

var providerContracts = func() contract.ProviderContracts {
	id := func(kind contract.ProviderContractKind, name string) contract.ID {
		id, err := contract.ProviderContractID(kind, name, 1)
		if err != nil {
			panic(err)
		}
		return id
	}
	return contract.ProviderContracts{Code: contract.AWS, Store: id(contract.StoreContract, StoreClass), Trust: id(contract.TrustContract, TrustClass), KMS: id(contract.KMSContract, "aws-kms-rsa3072-oaep-sha256")}
}()

func Checks() contract.ProviderChecks { return checks }

var checks = func() contract.ProviderChecks {
	v, err := contract.NewProviderChecks(Contracts(), DecodeKMSIdentities, validStoreToken, storeconfig.Codec(), keyselector.Valid)
	if err != nil {
		panic(err)
	}
	return v
}()
