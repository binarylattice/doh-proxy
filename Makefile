APP_NAME = dohproxy
HELPER_NAME = dohproxy-helper
BUILD_DIR = build
DIST_DIR = dist
PKG_DIR = pkg_build
ROOT_DIR = $(PKG_DIR)/root
APP_BUNDLE = $(DIST_DIR)/$(APP_NAME).app
PKG_BUNDLE = $(ROOT_DIR)/Applications/$(APP_NAME).app
PKG_IDENTIFIER = com.binarylattice.dohproxy
PKG_VERSION = 1.0.0
PKG_OUTPUT = $(DIST_DIR)/$(APP_NAME)-$(PKG_VERSION).pkg

all: pkg

clean:
	rm -rf $(BUILD_DIR) $(DIST_DIR) $(PKG_DIR)

build:
	mkdir -p $(BUILD_DIR) $(DIST_DIR)
	GOOS=darwin GOARCH=arm64 go build -o $(BUILD_DIR)/$(APP_NAME) ./cmd/$(APP_NAME)/
	go build -o $(BUILD_DIR)/$(HELPER_NAME) ./cmd/$(HELPER_NAME)/$(HELPER_NAME).go

# Create installable package
pkg: build
	# Clean up previous build artifacts
	rm -rf $(PKG_DIR)
	mkdir -p $(PKG_DIR)/root/Applications
	
	# Create package structure
	mkdir -p $(PKG_BUNDLE)/Contents/MacOS
	mkdir -p $(PKG_BUNDLE)/Contents/Resources
	
	# Copy files to package structure
	cp Info.plist $(PKG_BUNDLE)/Contents/
	cp $(BUILD_DIR)/$(APP_NAME) $(PKG_BUNDLE)/Contents/MacOS/
	cp $(BUILD_DIR)/$(HELPER_NAME) $(PKG_BUNDLE)/Contents/MacOS/
	cp Resources/$(APP_NAME).icns $(PKG_BUNDLE)/Contents/Resources/
	chmod +x $(PKG_BUNDLE)/Contents/MacOS/$(APP_NAME)
	chmod +x $(PKG_BUNDLE)/Contents/MacOS/$(HELPER_NAME)
	
	# Ensure scripts are executable
	chmod +x scripts/postinstall
	
	codesign --force --sign "-" \
			--identifier $(PKG_IDENTIFIER) \
			--deep \
			$(PKG_BUNDLE)

	# Build the package
	pkgbuild --root $(ROOT_DIR) \
	         --scripts scripts \
	         --identifier $(PKG_IDENTIFIER) \
	         --version $(PKG_VERSION) \
	         --install-location "/" \
	         $(PKG_OUTPUT)

	rm -fr $(PKG_BUNDLE)
	         
	@echo "Package created: $(PKG_OUTPUT)"

install: all
	installer -pkg $(PKG_OUTPUT) -target /

.PHONY: all clean build pkg install
