package aws

import "strings"

// Canary token services plant AWS keys in documents and repositories as
// tripwires: the key belongs to an IAM user without permissions in an
// account of the service, and any authenticated call with it, even
// sts:GetCallerIdentity, alerts whoever planted it. Such a key is not a
// leak to revoke. It is recognised offline by the account its id decodes
// to, so --verify never sends it anywhere, and after the fact by the name
// of the user STS reports for it.

const (
	canarytokensOrg = "canarytokens.org"
	otherCanary     = "another canary service"
	// canaryUserMarker is how canarytokens.org names the IAM user behind
	// each of its keys: canarytokens.com@@ and a random id.
	canaryUserMarker = "canarytokens.com@@"
)

// canaryAccounts maps the AWS accounts known to issue nothing but canary
// keys to the service that runs them.
//
// The ids come from trufflehog's AWS detector, the thinkstCanaryList and
// thinkstKnockoffsCanaryList in pkg/detectors/aws/access_keys/canary.go
// (https://github.com/trufflesecurity/trufflehog, checked at commit
// a6483ef05c3bee85ac73bb8579e48a6274a4daa1). trufflehog is licensed under
// the AGPL-3.0; patty takes the account ids from it, which are facts about
// those accounts, and none of its code. Each id is annotated with the
// trufflehog pull request that added it:
// https://github.com/trufflesecurity/trufflehog/pull/<number>.
var canaryAccounts = map[string]string{
	// canarytokens.org (Thinkst): "an AWS canary token generated at
	// canarytokens.org" in trufflehog's words.
	"052310077262": canarytokensOrg, // #2500
	"171436882533": canarytokensOrg, // #2500
	"534261010715": canarytokensOrg, // #2500
	"595918472158": canarytokensOrg, // #2500
	"717712589309": canarytokensOrg, // #2500
	"819147034852": canarytokensOrg, // #2500
	"992382622183": canarytokensOrg, // #2500
	"730335385048": canarytokensOrg, // #3117
	"266735846894": canarytokensOrg, // #3720
	"893192397702": canarytokensOrg, // #4070

	// Other canary services: "an off brand AWS Canary inspired by
	// canarytokens.org" in trufflehog's words. All added in #2500.
	"044858866125": otherCanary,
	"251535659677": otherCanary,
	"344043088457": otherCanary,
	"351906852752": otherCanary,
	"390477818340": otherCanary,
	"426127672474": otherCanary,
	"427150556519": otherCanary,
	"439872796651": otherCanary,
	"445142720921": otherCanary,
	"465867158099": otherCanary,
	"637958123769": otherCanary,
	"693412236332": otherCanary,
	"732624840810": otherCanary,
	"735421457923": otherCanary,
	"959235150393": otherCanary,
	"982842642351": otherCanary,
}

// canaryService names the canary service a key id belongs to, from the
// account it decodes to, or returns "" for any other key.
func canaryService(keyID string) string {
	return canaryAccounts[Account(keyID)]
}

// canaryARN reports whether STS named a canarytokens.org user as the
// owner of a key: arn:aws:iam::123456789012:user/canarytokens.com@@….
func canaryARN(arn string) bool {
	user, err := userName(arn)
	return err == nil && strings.Contains(user, canaryUserMarker)
}

// canaryUnverified is the verdict on a key known offline to be a canary.
func canaryUnverified(service string) string {
	return "canary token (" + service + "): not verified, verifying would fire its alert"
}
