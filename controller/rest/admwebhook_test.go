package rest

import (
	"testing"

	nvsysadmission "github.com/neuvector/neuvector/controller/nvk8sapi/nvvalidatewebhookcfg/admission"
	"github.com/neuvector/neuvector/controller/resource"
	"github.com/neuvector/neuvector/share/utils"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestParsePodStrictGroupsNeedsKubeletSupport(t *testing.T) {
	defer resource.SetK8sVersion("0.0")
	strict := corev1.SupplementalGroupsPolicyStrict
	pod := &corev1.PodSpec{
		SecurityContext: &corev1.PodSecurityContext{SupplementalGroupsPolicy: &strict},
		Containers:      []corev1.Container{{Name: "c", Image: "alpine:3.22"}},
	}
	// Before v1.36 a supported kubelet may be old enough to silently merge image groups.
	for version, want := range map[string]bool{"1.35": false, "1.36": true} {
		resource.SetK8sVersion(version)
		containers, err := parsePodSpec(&metav1.ObjectMeta{}, pod, false)
		if err != nil {
			t.Fatal(err)
		}
		if got := containers[idxContainers][0].StrictSupplementalGroups; got != want {
			t.Fatalf("k8s %s: strict = %v, want %v", version, got, want)
		}
	}
}

func TestParsePodGroupOverrides(t *testing.T) {
	podGID, overridesGID, fsGroup := int64(1000), int64(0), int64(2000)
	pod := &corev1.PodSpec{
		SecurityContext: &corev1.PodSecurityContext{
			RunAsGroup: &podGID, FSGroup: &fsGroup, SupplementalGroups: []int64{3000},
		},
		Containers: []corev1.Container{
			{Name: "default", Image: "alpine:3.22"},
			{Name: "override", Image: "alpine:3.22", SecurityContext: &corev1.SecurityContext{RunAsGroup: &overridesGID}},
		},
	}
	containers, err := parsePodSpec(&metav1.ObjectMeta{}, pod, false)
	if err != nil {
		t.Fatal(err)
	}
	for i, wantGID := range []int64{1000, 0} {
		c := containers[idxContainers][i]
		if c.RunAsGroup == nil || *c.RunAsGroup != wantGID || c.FSGroup == nil || *c.FSGroup != 2000 ||
			len(c.SupplementalGroups) != 1 || c.SupplementalGroups[0] != 3000 {
			t.Fatalf("container %s did not inherit or override pod groups as expected: %+v", c.Name, c)
		}
	}
}

func TestParseReqImageName(t *testing.T) {
	preTest()

	type testImage struct {
		image             string
		expectedRegistry  string
		expectedImageRepo string
		expectedImageTag  string
	}

	{
		defaultRegistries = utils.NewSet("https://index.docker.io/", "https://registry.hub.docker.com/", "https://registry-1.docker.io/") // all on lower-case

		admContainerInfo := &nvsysadmission.AdmContainerInfo{Image: "docker.io/iperf"}
		_ = parseReqImageName(admContainerInfo)
		if admContainerInfo.ImageRegistry.Intersect(defaultRegistries).Cardinality() != 3 || admContainerInfo.ImageRepo != "library/iperf" || admContainerInfo.ImageTag != "latest" {
			t.Errorf("Unexpected parseReqImageName result(%+v) for: %+v\n", admContainerInfo, admContainerInfo.Image)
		}

		testImages := []*testImage{
			{
				image:             "10.1.127.3:5000/neuvector/toolbox/selvam_coreos_http",
				expectedRegistry:  "https://10.1.127.3:5000/",
				expectedImageRepo: "neuvector/toolbox/selvam_coreos_http",
				expectedImageTag:  "latest",
			},
			{
				image:             "10.1.127.3:5000/neuvector/toolbox/selvam_coreos_http:RELEASE",
				expectedRegistry:  "https://10.1.127.3:5000/",
				expectedImageRepo: "neuvector/toolbox/selvam_coreos_http",
				expectedImageTag:  "RELEASE",
			},
			{
				image:             "10.1.127.3/library/ubuntu:2.51a",
				expectedRegistry:  "https://10.1.127.3/",
				expectedImageRepo: "library/ubuntu",
				expectedImageTag:  "2.51a",
			},
		}
		for _, testImage := range testImages {
			admContainerInfo.Image = testImage.image
			_ = parseReqImageName(admContainerInfo)
			if admContainerInfo.ImageRegistry.Cardinality() != 1 || !admContainerInfo.ImageRegistry.Contains(testImage.expectedRegistry) ||
				admContainerInfo.ImageRepo != testImage.expectedImageRepo || admContainerInfo.ImageTag != testImage.expectedImageTag {
				t.Errorf("Unexpected parseReqImageName result(%+v) for: %+v\n", admContainerInfo, admContainerInfo.Image)
				break
			}
		}
	}

	{
		admContainerInfo := &nvsysadmission.AdmContainerInfo{}
		testImages := []*testImage{
			{
				image:             "docker-registry.default.svc:5000/php-demo-test/php-demo:9331d393add1b2bc0f984e31c4ff75d30938ecadc5cdcca433c3ffaff1c42e43",
				expectedRegistry:  "https://docker-registry.default.svc:5000/",
				expectedImageRepo: "php-demo-test/php-demo",
				expectedImageTag:  "9331d393add1b2bc0f984e31c4ff75d30938ecadc5cdcca433c3ffaff1c42e43",
			},
			{
				image:             "docker-registry.default.svc:5000/php-demo-test/php-demo@sha256:9331d393add1b2bc0f984e31c4ff75d30938ecadc5cdcca433c3ffaff1c42e43",
				expectedRegistry:  "https://docker-registry.default.svc:5000/",
				expectedImageRepo: "php-demo-test/php-demo",
				expectedImageTag:  "sha256:9331d393add1b2bc0f984e31c4ff75d30938ecadc5cdcca433c3ffaff1c42e43",
			},
		}
		for _, testImage := range testImages {
			admContainerInfo.Image = testImage.image
			_ = parseReqImageName(admContainerInfo)
			if admContainerInfo.ImageRegistry.Cardinality() != 1 || !admContainerInfo.ImageRegistry.Contains(testImage.expectedRegistry) ||
				admContainerInfo.ImageRepo != testImage.expectedImageRepo || admContainerInfo.ImageTag != testImage.expectedImageTag {
				t.Errorf("Unexpected parseReqImageName result(%+v) for: %+v\n", admContainerInfo, admContainerInfo.Image)
			}
		}
	}

	postTest()
}

func TestScanEnvVarSecrets(t *testing.T) {
	preTest()

	vars := map[string]string{
		"env1":     "AIDA11ABLZS4A3QDU576",
		"env2":     "neuvector-svc-controller.neuvector",
		"env3":     "password:abcdefghijklmnop",
		"env4":     "api_token:12345abcdefghijklmnop",
		"PASSWORD": "aB12$eF34&gH56!iJ78@kL90",
		"API_KEY":  "aB12$eF34&gH56!iJ78@kL90",
	}
	expectedText := map[string]interface{}{
		"env1=AIDA11ABLZS4A3QDU...":            nil,
		"env3=password:abcdefghijklm...":       nil,
		"env4=api_token:12345abcdefghijklm...": nil,
		"PASSWORD=aB12$eF34&gH56!iJ78@k...":    nil,
		"API_KEY=aB12$eF34&gH56!iJ78@k...":     nil,
	}
	scanSecretLog := scanEnvVarSecrets(vars)
	if len(scanSecretLog) != 5 {
		t.Errorf("Expect 5 but only %d environment variables containing secret are found", len(scanSecretLog))
	} else {
		for _, log := range scanSecretLog {
			if _, ok := expectedText[log.Text]; !ok {
				t.Errorf("Unexpected text for diaplying an environment variable that contains secret: %s", log.Text)
			}
		}
	}

	postTest()
}

/* we don't skip any UPDATE request anymore in case some critical properties are changed in yaml file that should not be allowed by admission control rules
func TestWalkThruContainersForSkipUpdateLog(t *testing.T) {
	preTest()
	_, testFileName, _, _ := runtime.Caller(0)

	for i := 0; i < 1; i++ {
		dataFileName := filepath.Join(filepath.Dir(testFileName), "data", "request_update_deployment.json")
		data, err := os.ReadFile(dataFileName)
		if err != nil {
			t.Errorf("Read test data error: %s (%s)\n", dataFileName, err)
		}
		ar := admissionv1beta1.AdmissionReview{}
		if err := json.Unmarshal(data, &ar); err == nil {
			var deployment, oldDeployment appsv1.Deployment
			var objectMeta, oldObjectMeta *metav1.ObjectMeta
			var podTemplateSpec, oldPodTemplateSpec *corev1.PodTemplateSpec

			req := ar.Request
			if err := json.Unmarshal(req.Object.Raw, &deployment); err != nil {
				t.Errorf("Unexpected test data: %s (%s)\n", dataFileName, err)
				break
			}
			if err := json.Unmarshal(req.OldObject.Raw, &oldDeployment); err != nil {
				t.Errorf("Unexpected test data: %s (%s)\n", dataFileName, err)
				break
			}
			oldObjectMeta = &oldDeployment.ObjectMeta
			oldPodTemplateSpec = &oldDeployment.Spec.Template
			objectMeta = &deployment.ObjectMeta
			podTemplateSpec = &deployment.Spec.Template

			var stamps api.AdmCtlTimeStamps
			admResObject, _ := parseAdmRequest(req, objectMeta, podTemplateSpec)
			oldContainers, _ := parseAdmReqOldObj(req, oldObjectMeta, oldPodTemplateSpec)
			admResult := walkThruContainers(admission.NvAdmValidateType, admResObject, oldContainers, OPERATION_UPDATE, &stamps)
		} else {
			t.Errorf("Unexpected test data: %s (%s)\n", dataFileName, err)
		}
	}
	postTest()
}
*/
