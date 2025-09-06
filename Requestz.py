import requests
import os
import hashlib
from urllib.parse import urlparse
from typing import List, Set

class UbuntuImageFetcher:
    def __init__(self):
        self.downloaded_hashes: Set[str] = set()
        self.create_directories()
        
    def create_directories(self):
        """Create necessary directories if they don't exist"""
        os.makedirs("Fetched_Images", exist_ok=True)
        os.makedirs("Quarantine", exist_ok=True)
        
    def calculate_file_hash(self, content: bytes) -> str:
        """Calculate SHA-256 hash of file content for duplicate detection"""
        return hashlib.sha256(content).hexdigest()
    
    def is_safe_file_type(self, response) -> bool:
        """Check if the file type is safe to download"""
        content_type = response.headers.get('content-type', '').lower()
        
        # Safe image types
        safe_image_types = {
            'image/jpeg', 'image/jpg', 'image/png', 'image/gif',
            'image/bmp', 'image/webp', 'image/svg+xml'
        }
        
        # Potentially dangerous types to block
        dangerous_types = {
            'application/javascript', 'application/x-javascript',
            'text/javascript', 'application/x-sh', 'application/x-bat',
            'application/x-csh', 'application/x-shar', 'application/octet-stream'
        }
        
        if content_type in dangerous_types:
            return False
            
        # Allow safe image types and unknown types (with warning)
        return content_type in safe_image_types or not content_type.startswith('application/')
    
    def validate_http_headers(self, response) -> bool:
        """Validate important HTTP headers before downloading"""
        headers = response.headers
        
        # Check content-length to avoid huge files
        content_length = headers.get('content-length')
        if content_length and int(content_length) > 50 * 1024 * 1024:  # 50MB limit
            print(f"⚠️  File too large: {int(content_length)/1024/1024:.2f}MB")
            return False
            
        # Check content-type to ensure it's an image
        content_type = headers.get('content-type', '')
        if not content_type.startswith('image/'):
            print(f"⚠️  Not an image file: {content_type}")
            # We'll still allow non-image files but with quarantine
            return True
            
        return True
    
    def sanitize_filename(self, filename: str) -> str:
        """Sanitize filename to prevent path traversal attacks"""
        # Remove directory path components
        filename = os.path.basename(filename)
        
        # Remove potentially dangerous characters
        dangerous_chars = ['/', '\\', ':', '*', '?', '"', '<', '>', '|']
        for char in dangerous_chars:
            filename = filename.replace(char, '_')
            
        # Add extension if missing
        if '.' not in filename:
            filename += '.jpg'
            
        return filename
    
    def download_image(self, url: str, quarantine: bool = False) -> bool:
        """Download a single image with safety checks"""
        try:
            print(f"\n🔍 Processing: {url}")
            
            # Send HEAD request first to check headers
            head_response = requests.head(url, timeout=10, allow_redirects=True)
            head_response.raise_for_status()
            
            if not self.validate_http_headers(head_response):
                print("✗ Headers validation failed")
                return False
            
            # Download the actual content
            response = requests.get(url, timeout=15, stream=True)
            response.raise_for_status()
            
            # Check file type safety
            if not self.is_safe_file_type(response):
                print("✗ Unsafe file type detected")
                quarantine = True
            
            content = response.content
            
            # Check for duplicates
            file_hash = self.calculate_file_hash(content)
            if file_hash in self.downloaded_hashes:
                print("⏭️  Duplicate image skipped")
                return True
                
            # Extract and sanitize filename
            parsed_url = urlparse(url)
            filename = os.path.basename(parsed_url.path)
            filename = self.sanitize_filename(filename) if filename else "downloaded_image"
            
            # Determine save location
            folder = "Quarantine" if quarantine else "Fetched_Images"
            filepath = os.path.join(folder, filename)
            
            # Ensure unique filename
            counter = 1
            base_name, ext = os.path.splitext(filepath)
            while os.path.exists(filepath):
                filepath = f"{base_name}_{counter}{ext}"
                counter += 1
            
            # Save the file
            with open(filepath, 'wb') as f:
                f.write(content)
            
            # Add to downloaded hashes
            self.downloaded_hashes.add(file_hash)
            
            status = "quarantined" if quarantine else "fetched"
            print(f"✓ Successfully {status}: {filename}")
            return True
            
        except requests.exceptions.RequestException as e:
            print(f"✗ Connection error: {e}")
            return False
        except Exception as e:
            print(f"✗ An error occurred: {e}")
            return False
    
    def process_multiple_urls(self, urls: List[str]):
        """Process multiple URLs"""
        successful = 0
        total = len(urls)
        
        print(f"\n📥 Processing {total} URLs...")
        
        for i, url in enumerate(urls, 1):
            print(f"\n[{i}/{total}] ", end="")
            if self.download_image(url.strip()):
                successful += 1
        
        print(f"\n🎉 Download complete: {successful}/{total} successful")
        print("Connection strengthened. Community enriched.")
    
    def load_urls_from_file(self, filename: str) -> List[str]:
        """Load URLs from a text file"""
        try:
            with open(filename, 'r') as f:
                urls = [line.strip() for line in f if line.strip()]
            return urls
        except FileNotFoundError:
            print(f"✗ File not found: {filename}")
            return []
        except Exception as e:
            print(f"✗ Error reading file: {e}")
            return []

def main():
    print("Welcome to the Enhanced Ubuntu Image Fetcher")
    print("A tool for mindfully collecting images from the web\n")
    
    fetcher = UbuntuImageFetcher()
    
    print("Choose input method:")
    print("1. Enter URLs manually")
    print("2. Load URLs from file")
    
    choice = input("\nEnter your choice (1 or 2): ")
    
    if choice == "2":
        filename = input("Enter filename (e.g., urls.txt): ")
        urls = fetcher.load_urls_from_file(filename)
        if not urls:
            return
    else:
        print("\nEnter image URLs (one per line). Press Enter twice to finish:")
        urls = []
        while True:
            url = input().strip()
            if not url:
                break
            urls.append(url)
    
    if not urls:
        print("No URLs provided.")
        return
    
    fetcher.process_multiple_urls(urls)

if __name__ == "__main__":
    main()