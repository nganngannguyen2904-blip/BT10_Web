package vn.iotstar.models;

import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@AllArgsConstructor
@NoArgsConstructor
@Data
public class InspectJwtRequest {
    @NotBlank(message = "Token is required")
    private String token;
}
