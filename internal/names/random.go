package names

import (
	"crypto/rand"
	"encoding/hex"
	random "math/rand/v2"
	"strings"
)

const temporaryPrefix = "tmp-"
const temporarySuffixBytes = 12

var adjectives = [...]string{
	"absurd", "ancient", "astral", "bewitched", "bold", "bouncy", "brisk", "chaotic",
	"cheeky", "cinnamon", "clandestine", "cosmic", "cranky", "crispy", "curious", "dapper",
	"diabolic", "dizzy", "dramatic", "electric", "enchanted", "feral", "fizzy", "fluffy",
	"furtive", "ghostly", "glittery", "gnarly", "grumpy", "haunted", "heroic", "hungry",
	"jelly", "jolly", "lucky", "lunar", "mellow", "midnight", "mischievous", "mossy",
	"mutant", "neon", "noisy", "odd", "orbiting", "peculiar", "pixelated", "prickly",
	"reckless", "rogue", "rowdy", "rubber", "shifty", "silly", "sleepy", "sneaky",
	"spicy", "spooky", "squeaky", "stealthy", "tiny", "turbo", "wobbly", "zesty",
}

var nouns = [...]string{
	"alpaca", "avocado", "bagel", "bandit", "basilisk", "biscuit", "blob", "bubble",
	"burrito", "cactus", "capybara", "cheddar", "churro", "claw", "comet", "cookie",
	"crab", "croissant", "crow", "donut", "dragon", "druid", "dumpling", "duck",
	"falafel", "flamingo", "fork", "ghost", "gnome", "goose", "goblin", "gremlin",
	"hamster", "kiwi", "kraken", "lemur", "llama", "marmot", "mochi", "moth",
	"nacho", "noodle", "octopus", "otter", "pancake", "pickle", "pigeon", "pistachio",
	"pretzel", "puffin", "quokka", "raccoon", "radish", "ramen", "ravioli", "salsa",
	"sasquatch", "sloth", "snail", "squid", "taco", "teapot", "toaster", "waffle",
}

// Random suggests a DNS label. The relay checks availability when assigning it.
func Random() string {
	return adjectives[random.IntN(len(adjectives))] + "-" + nouns[random.IntN(len(nouns))]
}

// RandomTemporary creates a session label outside the user-selectable name space.
func RandomTemporary() string {
	var suffix [temporarySuffixBytes]byte
	rand.Read(suffix[:])
	return temporaryPrefix + Random() + "-" + hex.EncodeToString(suffix[:])
}

// IsTemporary identifies the naming pattern reserved for session labels.
func IsTemporary(label string) bool {
	if !strings.HasPrefix(label, temporaryPrefix) {
		return false
	}
	suffix := label[strings.LastIndexByte(label, '-')+1:]
	if len(suffix) != hex.EncodedLen(temporarySuffixBytes) {
		return false
	}
	_, err := hex.DecodeString(suffix)
	return err == nil
}
