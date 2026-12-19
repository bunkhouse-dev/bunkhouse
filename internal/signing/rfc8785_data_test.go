package signing_test

// The test data that RFC 8785 points to in its Appendix I, "JCS source code
// and extensive test data": the six pairs of files under testdata/input and
// testdata/output in that repository, byte for byte.
// TestRFC8785ReferenceDataIsIntact checks each against its SHA-256. A file
// that ends in a newline ends in one here. The output of weird.json holds two
// control characters, U+0080 and U+007F, so it is written as a quoted string.
//
// What C2 makes of each one is in TestRFC8785ReferenceData.
var referenceData = []struct {
	name         string
	input        string
	inputSHA256  string
	output       string
	outputSHA256 string
}{
	{
		name: "arrays.json",
		input: `[
  56,
  {
    "d": true,
    "10": null,
    "1": [ ]
  }
]
`,
		inputSHA256:  "e503b6d71d1afa595b1c74b1016445c944cd89f90418066b23de1aeda7d17563",
		output:       `[56,{"1":[],"10":null,"d":true}]`,
		outputSHA256: "099601b171cafed97c333f8878d68e7f8c8f795412adb34b2fdcf0e7c7beac42",
	},
	{
		name: "french.json",
		input: `{
  "peach": "This sorting order",
  "péché": "is wrong according to French",
  "pêche": "but canonicalization MUST",
  "sin":   "ignore locale"
}
`,
		inputSHA256:  "03676a951cd8753ac62589f72eb2105cc782c33425418cfe1d517c111f6e5d5a",
		output:       `{"peach":"This sorting order","péché":"is wrong according to French","pêche":"but canonicalization MUST","sin":"ignore locale"}`,
		outputSHA256: "d99d0ebdcb0033cb858cfa830ae46bc0fb3309413b271f1da828c89901a27ed5",
	},
	{
		name: "structures.json",
		input: `{
  "1": {"f": {"f": "hi","F": 5} ,"\n": 56.0},
  "10": { },
  "": "empty",
  "a": { },
  "111": [ {"e": "yes","E": "no" } ],
  "A": { }
}`,
		inputSHA256:  "d66893805be1784116af50af3110d08766c70a6b4aad93374723f72346e7aaa6",
		output:       `{"":"empty","1":{"\n":56,"f":{"F":5,"f":"hi"}},"10":{},"111":[{"E":"no","e":"yes"}],"A":{},"a":{}}`,
		outputSHA256: "605f65004ec2db7692522a0852c22f1c989e036d547e88963d1a3143cf3195d5",
	},
	{
		name: "unicode.json",
		input: `{
  "Unnormalized Unicode":"A\u030a"
}
`,
		inputSHA256:  "4621864e014d4a805a563f55b9ea20aba4a2d2dc09c7394f625496998c00702c",
		output:       `{"Unnormalized Unicode":"Å"}`,
		outputSHA256: "0d99aad92a125196ff887876643fd3206786a84ddce2cee52ba4ad256d2381d3",
	},
	{
		name: "values.json",
		input: `{
  "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
  "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
  "literals": [null, true, false]
}`,
		inputSHA256:  "c4a041b503d6bc236036ef44db4dac499272f60fc22c40dc3b7a54870ba6f1c3",
		output:       `{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`,
		outputSHA256: "2d5e01a318d0f0879ab568c4be289c8b1f64ef8921a53c6277d5e069978baacb",
	},
	{
		name: "weird.json",
		input: `{
  "\u20ac": "Euro Sign",
  "\r": "Carriage Return",
  "\u000a": "Newline",
  "1": "One",
  "\u0080": "Control\u007f",
  "\ud83d\ude02": "Smiley",
  "\u00f6": "Latin Small Letter O With Diaeresis",
  "\ufb33": "Hebrew Letter Dalet With Dagesh",
  "</script>": "Browser Challenge"
}
`,
		inputSHA256:  "a3a905266bd4a49a969274ea69baa14ee0c4af0ead926d6fa2b7612b4af75387",
		output:       "{\"\\n\":\"Newline\",\"\\r\":\"Carriage Return\",\"1\":\"One\",\"</script>\":\"Browser Challenge\",\"\u0080\":\"Control\u007f\",\"ö\":\"Latin Small Letter O With Diaeresis\",\"€\":\"Euro Sign\",\"😂\":\"Smiley\",\"דּ\":\"Hebrew Letter Dalet With Dagesh\"}",
		outputSHA256: "6af595a9aa80110b964b4de3f82a05fa6ae7423005019bacfa2620dddc4e94d1",
	},
}
