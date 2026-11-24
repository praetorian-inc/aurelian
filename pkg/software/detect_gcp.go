package software

// gcpDecoders maps a GCP asset type to its decoders. Filled in by the GCP
// decoder task; declared here so the registry merge has something to read.
var gcpDecoders = map[string][]decoder{}
