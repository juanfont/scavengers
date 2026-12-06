package controller

import "testing"

func TestPolicyObjectsHaveResources(t *testing.T) {
	for _, o := range PolicyObjects(nil) {
		if _, err := gvrOf(o); err != nil {
			t.Error(err)
		}
	}
}
