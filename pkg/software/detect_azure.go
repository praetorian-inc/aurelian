package software

// azureDecoders maps an Azure resource type to its decoders. Keys are
// lowercase, which is the form ARG reports and the form decodersFor
// canonicalises to.
var azureDecoders = map[string][]decoder{}
