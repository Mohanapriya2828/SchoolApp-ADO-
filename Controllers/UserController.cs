using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using WindowsWebApp.API.Models;
using Microsoft.AspNetCore.Authorization;

namespace WindowsWebApp.API.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class UserController : ControllerBase
    {
        private readonly IConfiguration _configuration;
        private string ConnectionString => _configuration.GetConnectionString("DefaultConnection");

        public UserController(IConfiguration configuration)
        {
            _configuration = configuration;
        }

        [HttpPost("register")]
        public IActionResult Register(User user)
        {
            user.HashPassword(user.PasswordHash);

            using SqlConnection conn = new(ConnectionString);
            conn.Open();

            string query = @"INSERT INTO Users 
                            (Name, DOB, Age, Department, Designation, Email, PhoneNumber, Address, Password, Role, IsActive, CreatedAt) 
                            VALUES (@Name, @DOB, @Age, @Department, @Designation, @Email, @PhoneNumber, @Address, @Password, @Role, @IsActive, @CreatedAt)";

            using SqlCommand cmd = new(query, conn);
            cmd.Parameters.AddWithValue("@Name", user.Name);
            cmd.Parameters.AddWithValue("@DOB", user.DOB);
            cmd.Parameters.AddWithValue("@Age", user.Age);
            cmd.Parameters.AddWithValue("@Department", user.Department);
            cmd.Parameters.AddWithValue("@Designation", user.Designation);
            cmd.Parameters.AddWithValue("@Email", user.Email);
            cmd.Parameters.AddWithValue("@PhoneNumber", user.PhoneNumber);
            cmd.Parameters.AddWithValue("@Address", user.Address);
            cmd.Parameters.AddWithValue("@Password", user.PasswordHash);
            cmd.Parameters.AddWithValue("@Role", user.Role);
            cmd.Parameters.AddWithValue("@IsActive", user.IsActive);
            cmd.Parameters.AddWithValue("@CreatedAt", DateTime.Now);

            cmd.ExecuteNonQuery();
            return Ok("User registered successfully.");
        }

        [HttpPost("login")]
        public IActionResult Login(string email, string password)
        {
            using SqlConnection conn = new(ConnectionString);
            conn.Open();

            string query = "SELECT * FROM Users WHERE Email=@Email AND DeletedAt IS NULL";
            using SqlCommand cmd = new(query, conn);
            cmd.Parameters.AddWithValue("@Email", email);

            using SqlDataReader reader = cmd.ExecuteReader();
            if (!reader.Read()) return Unauthorized("Invalid credentials.");

            var user = new User
            {
                Id = (int)reader["Id"],
                Email = reader["Email"].ToString(),
                PasswordHash = reader["Password"].ToString(),
                Role = reader["Role"].ToString()
            };

            if (!user.VerifyPassword(password)) return Unauthorized("Invalid credentials.");

            string token = user.GenerateJwtToken(_configuration["JwtSettings:SecretKey"]);
            return Ok(new { Token = token });
        }

        [HttpGet]
        [Authorize(Roles = "Teacher,Student")]
        public IActionResult GetAll()
        {
            if (User.IsInRole("Student") || User.IsInRole("Teacher"))
            {
                List<User> users = new();
                using SqlConnection conn = new(ConnectionString);
                conn.Open();

                string query = "SELECT * FROM Users WHERE DeletedAt IS NULL";
                using SqlCommand cmd = new(query, conn);
                using SqlDataReader reader = cmd.ExecuteReader();
                while (reader.Read())
                {
                    users.Add(new User
                    {
                        Id = (int)reader["Id"],
                        Name = reader["Name"].ToString(),
                        DOB = (DateTime)reader["DOB"],
                        Age = (int)reader["Age"],
                        Department = reader["Department"].ToString(),
                        Designation = reader["Designation"].ToString(),
                        Email = reader["Email"].ToString(),
                        PhoneNumber = reader["PhoneNumber"].ToString(),
                        Address = reader["Address"].ToString(),
                        Role = reader["Role"].ToString(),
                        IsActive = (bool)reader["IsActive"],
                        CreatedAt = (DateTime)reader["CreatedAt"],
                        UpdatedAt = reader["UpdatedAt"] == DBNull.Value ? null : (DateTime?)reader["UpdatedAt"],
                        DeletedAt = reader["DeletedAt"] == DBNull.Value ? null : (DateTime?)reader["DeletedAt"]
                    });
                }
                return Ok(users);
            }
            return Forbid();
        }

        [HttpPut("update/{id}")]
        [Authorize(Roles = "Teacher")]
        public IActionResult Update(int id, User user)
        {
            using SqlConnection conn = new(ConnectionString);
            conn.Open();

            string query = @"UPDATE Users SET 
                            Name=@Name, DOB=@DOB, Age=@Age, Department=@Department, Designation=@Designation,
                            Email=@Email, PhoneNumber=@PhoneNumber, Address=@Address, Role=@Role,
                            IsActive=@IsActive, UpdatedAt=@UpdatedAt
                            WHERE Id=@Id AND DeletedAt IS NULL";

            using SqlCommand cmd = new(query, conn);
            cmd.Parameters.AddWithValue("@Id", id);
            cmd.Parameters.AddWithValue("@Name", user.Name);
            cmd.Parameters.AddWithValue("@DOB", user.DOB);
            cmd.Parameters.AddWithValue("@Age", user.Age);
            cmd.Parameters.AddWithValue("@Department", user.Department);
            cmd.Parameters.AddWithValue("@Designation", user.Designation);
            cmd.Parameters.AddWithValue("@Email", user.Email);
            cmd.Parameters.AddWithValue("@PhoneNumber", user.PhoneNumber);
            cmd.Parameters.AddWithValue("@Address", user.Address);
            cmd.Parameters.AddWithValue("@Role", user.Role);
            cmd.Parameters.AddWithValue("@IsActive", user.IsActive);
            cmd.Parameters.AddWithValue("@UpdatedAt", DateTime.Now);

            cmd.ExecuteNonQuery();
            return Ok("User updated successfully.");
        }

        [HttpDelete("delete/{id}")]
        [Authorize(Roles = "Teacher")]
        public IActionResult Delete(int id)
        {
            using SqlConnection conn = new(ConnectionString);
            conn.Open();

            string query = @"UPDATE Users SET DeletedAt=@DeletedAt, IsActive=0 WHERE Id=@Id AND DeletedAt IS NULL";
            using SqlCommand cmd = new(query, conn);
            cmd.Parameters.AddWithValue("@Id", id);
            cmd.Parameters.AddWithValue("@DeletedAt", DateTime.Now);

            cmd.ExecuteNonQuery();
            return Ok("User soft-deleted successfully.");
        }
    }
}
